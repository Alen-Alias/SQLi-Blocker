package caddysqli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(SQLiBlocker{})
	httpcaddyfile.RegisterHandlerDirective("sqli_blocker", parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("sqli_blocker", httpcaddyfile.Before, "reverse_proxy")
}

// SQLiBlocker is a Caddy v2 HTTP middleware that inspects incoming requests
// for SQL injection payloads and either blocks (HTTP 403 JSON) or monitors them.
type SQLiBlocker struct {
	Config

	logger    *zap.Logger
	inspector Inspector

	excludedExact    map[string]struct{}
	excludedPrefixes []string

	auditFile *os.File
	auditMu   *sync.Mutex
}

// Compile-time interface guards.
var (
	_ caddy.Module                = (*SQLiBlocker)(nil)
	_ caddy.Provisioner           = (*SQLiBlocker)(nil)
	_ caddy.Validator             = (*SQLiBlocker)(nil)
	_ caddy.CleanerUpper          = (*SQLiBlocker)(nil)
	_ caddyhttp.MiddlewareHandler = (*SQLiBlocker)(nil)
	_ caddyfile.Unmarshaler       = (*SQLiBlocker)(nil)
)

// CaddyModule returns the Caddy module information.
func (SQLiBlocker) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.sqli_blocker",
		New: func() caddy.Module { return new(SQLiBlocker) },
	}
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var m SQLiBlocker
	err := m.UnmarshalCaddyfile(h.Dispenser)
	return &m, err
}

// UnmarshalCaddyfile implements caddyfile.Unmarshaler.
//
// Syntax:
//
//	sqli_blocker {
//	    mode <enforce|monitor>
//	    max_body_bytes <bytes>
//	    audit_log_path <path>
//	    max_decode_passes <count>
//	    excluded_paths <path...>
//	}
func (b *SQLiBlocker) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		if d.NextArg() {
			return d.ArgErr()
		}
		for d.NextBlock(0) {
			switch d.Val() {
			case "mode":
				if !d.NextArg() {
					return d.ArgErr()
				}
				b.Mode = d.Val()
				if d.NextArg() {
					return d.ArgErr()
				}
			case "max_body_bytes":
				if !d.NextArg() {
					return d.ArgErr()
				}
				v, err := strconv.ParseInt(d.Val(), 10, 64)
				if err != nil {
					return d.Errf("invalid max_body_bytes %q: %v", d.Val(), err)
				}
				b.MaxBodyBytes = v
				if d.NextArg() {
					return d.ArgErr()
				}
			case "audit_log_path":
				if !d.NextArg() {
					return d.ArgErr()
				}
				b.AuditLogPath = d.Val()
				if d.NextArg() {
					return d.ArgErr()
				}
			case "max_decode_passes":
				if !d.NextArg() {
					return d.ArgErr()
				}
				v, err := strconv.Atoi(d.Val())
				if err != nil {
					return d.Errf("invalid max_decode_passes %q: %v", d.Val(), err)
				}
				b.MaxDecodePasses = v
				if d.NextArg() {
					return d.ArgErr()
				}
			case "excluded_paths":
				args := d.RemainingArgs()
				if len(args) == 0 {
					return d.ArgErr()
				}
				b.ExcludedPaths = append(b.ExcludedPaths, args...)
			default:
				return d.Errf("unrecognized subdirective %q", d.Val())
			}
		}
	}
	return nil
}

// Provision initializes defaults, logger, path matchers, audit log writer, and inspector once.
func (b *SQLiBlocker) Provision(ctx caddy.Context) error {
	if b.Mode == "" {
		b.Mode = ModeEnforce
	}
	if b.MaxBodyBytes <= 0 {
		b.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if b.MaxDecodePasses <= 0 {
		b.MaxDecodePasses = DefaultMaxDecodePasses
	}

	b.logger = ctx.Logger()
	if b.logger == nil {
		b.logger = zap.NewNop()
	}

	b.excludedExact = make(map[string]struct{})
	b.excludedPrefixes = nil
	for _, p := range b.ExcludedPaths {
		if strings.HasSuffix(p, "*") {
			b.excludedPrefixes = append(b.excludedPrefixes, strings.TrimSuffix(p, "*"))
		} else {
			b.excludedExact[p] = struct{}{}
		}
	}

	if b.AuditLogPath != "" {
		f, err := os.OpenFile(b.AuditLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			return fmt.Errorf("opening audit_log_path %q: %w", b.AuditLogPath, err)
		}
		b.auditFile = f
		b.auditMu = &sync.Mutex{}
	}

	if b.inspector == nil {
		b.inspector = newDefaultInspector(b.MaxDecodePasses)
	}

	return nil
}

// Validate verifies the provisioned configuration.
func (b *SQLiBlocker) Validate() error {
	switch b.Mode {
	case ModeEnforce, ModeMonitor:
	default:
		return fmt.Errorf("invalid mode %q: must be %q or %q", b.Mode, ModeEnforce, ModeMonitor)
	}
	if b.MaxBodyBytes <= 0 {
		return fmt.Errorf("max_body_bytes must be positive, got %d", b.MaxBodyBytes)
	}
	if b.MaxDecodePasses <= 0 {
		return fmt.Errorf("max_decode_passes must be positive, got %d", b.MaxDecodePasses)
	}
	for _, p := range b.ExcludedPaths {
		if p == "" || !strings.HasPrefix(p, "/") {
			return fmt.Errorf("excluded_paths entry %q must be non-empty and start with '/'", p)
		}
	}
	return nil
}

// Cleanup releases resources opened during Provision (such as the audit log file).
func (b *SQLiBlocker) Cleanup() error {
	if b.auditFile != nil {
		err := b.auditFile.Close()
		b.auditFile = nil
		return err
	}
	return nil
}

// ServeHTTP inspects the incoming request for SQL injection and enforces or logs the decision.
func (b *SQLiBlocker) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if b.isExcluded(r.URL.Path) {
		return next.ServeHTTP(w, r)
	}

	fields, err := b.extractFields(r)
	if err != nil {
		b.logger.Warn("failed to read request body for sqli inspection",
			zap.String("method", r.Method),
			zap.String("path", r.URL.Path),
			zap.Error(err),
		)
		return next.ServeHTTP(w, r)
	}

	ctx := r.Context()
	for _, field := range fields {
		if field.Value == "" {
			continue
		}
		decision := b.inspector.Inspect(ctx, field.Value)
		switch decision.Action {
		case ActionBlock:
			b.logDecision(r, field, decision)
			if b.Mode == ModeEnforce {
				return writeForbiddenJSON(w, decision)
			}
			// In monitor mode, log the block decision and allow the request through.
			return next.ServeHTTP(w, r)
		case ActionUncertain:
			b.logger.Debug("uncertain sqli inspection result",
				zap.String("source", field.Source),
				zap.String("key", field.Key),
				zap.String("rule_id", decision.RuleID),
				zap.Float64("confidence", decision.Confidence),
			)
		}
	}

	return next.ServeHTTP(w, r)
}

func (b *SQLiBlocker) isExcluded(reqPath string) bool {
	if _, ok := b.excludedExact[reqPath]; ok {
		return true
	}
	for _, prefix := range b.excludedPrefixes {
		if strings.HasPrefix(reqPath, prefix) {
			return true
		}
	}
	return false
}

func (b *SQLiBlocker) extractFields(r *http.Request) ([]Field, error) {
	var fields []Field

	if r.URL.Path != "" {
		fields = append(fields, Field{Source: "path", Key: "path", Value: r.URL.Path})
	}
	if r.URL.RawQuery != "" {
		fields = append(fields, Field{Source: "query", Key: "_raw", Value: r.URL.RawQuery})
		for k, vals := range r.URL.Query() {
			for _, v := range vals {
				fields = append(fields, Field{Source: "query", Key: k, Value: v})
			}
		}
	}

	for _, hdr := range []string{"User-Agent", "Referer", "X-Forwarded-For"} {
		if val := r.Header.Get(hdr); val != "" {
			fields = append(fields, Field{Source: "header", Key: hdr, Value: val})
		}
	}

	for _, c := range r.Cookies() {
		if c.Value != "" {
			fields = append(fields, Field{Source: "cookie", Key: c.Name, Value: c.Value})
		}
	}

	if r.Body != nil && r.ContentLength != 0 {
		origBody := r.Body
		limited := io.LimitReader(origBody, b.MaxBodyBytes)
		buf, err := io.ReadAll(limited)
		if err != nil {
			r.Body = restoreBody(buf, origBody)
			return nil, err
		}
		// Restore r.Body so downstream handlers receive the complete body unmodified.
		r.Body = restoreBody(buf, origBody)

		if len(buf) > 0 {
			bodyStr := string(buf)
			fields = append(fields, Field{Source: "body", Key: "_raw", Value: bodyStr})
			if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
				if formVals, err := url.ParseQuery(bodyStr); err == nil {
					for k, vals := range formVals {
						for _, v := range vals {
							fields = append(fields, Field{Source: "body_form", Key: k, Value: v})
						}
					}
				}
			}
		}
	}

	return fields, nil
}

type restoredBody struct {
	io.Reader
	closer io.Closer
}

func (rb *restoredBody) Close() error {
	return rb.closer.Close()
}

func restoreBody(prefix []byte, orig io.ReadCloser) io.ReadCloser {
	if len(prefix) == 0 {
		return orig
	}
	return &restoredBody{
		Reader: io.MultiReader(bytes.NewReader(prefix), orig),
		closer: orig,
	}
}

type auditEvent struct {
	Timestamp   string   `json:"timestamp"`
	Mode        string   `json:"mode"`
	RemoteAddr  string   `json:"remote_addr"`
	Method      string   `json:"method"`
	Path        string   `json:"path"`
	Source      string   `json:"source"`
	Key         string   `json:"key"`
	Decision    Decision `json:"decision"`
}

func (b *SQLiBlocker) logDecision(r *http.Request, field Field, d Decision) {
	b.logger.Warn("sqli detected",
		zap.String("mode", b.Mode),
		zap.String("remote_addr", r.RemoteAddr),
		zap.String("method", r.Method),
		zap.String("path", r.URL.Path),
		zap.String("source", field.Source),
		zap.String("key", field.Key),
		zap.String("action", string(d.Action)),
		zap.String("stage", d.Stage),
		zap.String("attack_class", d.AttackClass),
		zap.String("rule_id", d.RuleID),
		zap.Float64("confidence", d.Confidence),
		zap.String("reason", d.Reason),
	)

	if b.auditFile == nil {
		return
	}

	ev := auditEvent{
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		Mode:       b.Mode,
		RemoteAddr: r.RemoteAddr,
		Method:     r.Method,
		Path:       r.URL.Path,
		Source:     field.Source,
		Key:        field.Key,
		Decision:   d,
	}
	line, err := json.Marshal(ev)
	if err != nil {
		b.logger.Error("failed to marshal sqli audit event", zap.Error(err))
		return
	}
	line = append(line, '\n')

	b.auditMu.Lock()
	_, writeErr := b.auditFile.Write(line)
	b.auditMu.Unlock()
	if writeErr != nil {
		b.logger.Error("failed to write sqli audit log", zap.Error(writeErr))
	}
}

type forbiddenResponse struct {
	Error       string `json:"error"`
	Reason      string `json:"reason"`
	RuleID      string `json:"rule_id,omitempty"`
	AttackClass string `json:"attack_class,omitempty"`
}

func writeForbiddenJSON(w http.ResponseWriter, d Decision) error {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	resp := forbiddenResponse{
		Error:       "forbidden",
		Reason:      d.Reason,
		RuleID:      d.RuleID,
		AttackClass: d.AttackClass,
	}
	if resp.Reason == "" {
		resp.Reason = "request blocked by SQL injection policy"
	}
	return json.NewEncoder(w).Encode(resp)
}

// defaultInspector provides a zero-CGO, stdlib-only multi-stage SQLi inspector.
type defaultInspector struct {
	maxDecodePasses int
	rules           []sqliRule
}

type sqliRule struct {
	id          string
	attackClass string
	confidence  float64
	reason      string
	pattern     *regexp.Regexp
}

func newDefaultInspector(maxDecodePasses int) *defaultInspector {
	rules := []sqliRule{
		{
			id:          "SQLI-UNION-001",
			attackClass: "union_based",
			confidence:  0.95,
			reason:      "UNION SELECT injection pattern detected",
			pattern:     regexp.MustCompile(`(?i)\bunion\s+(?:all\s+)?select\b`),
		},
		{
			id:          "SQLI-TAUTOLOGY-001",
			attackClass: "boolean_tautology",
			confidence:  0.92,
			reason:      "boolean tautology injection pattern detected",
			pattern:     regexp.MustCompile(`(?i)(?:'|"|\b)\s*(?:or|and)\s+(?:1\s*=\s*1|true|'[^']*'\s*=\s*'[^']*')`),
		},
		{
			id:          "SQLI-STACKED-001",
			attackClass: "stacked_query",
			confidence:  0.95,
			reason:      "stacked SQL statement detected",
			pattern:     regexp.MustCompile(`(?i);\s*(?:drop|alter|truncate|delete|insert|update|exec|execute|create)\b`),
		},
		{
			id:          "SQLI-TIME-001",
			attackClass: "time_based_blind",
			confidence:  0.93,
			reason:      "time-based blind SQLi function detected",
			pattern:     regexp.MustCompile(`(?i)\b(?:sleep\s*\(|benchmark\s*\(|pg_sleep\s*\(|waitfor\s+delay\b)`),
		},
		{
			id:          "SQLI-ERROR-001",
			attackClass: "error_based",
			confidence:  0.90,
			reason:      "error-based or metadata probing SQLi pattern detected",
			pattern:     regexp.MustCompile(`(?i)\b(?:extractvalue|updatexml)\s*\(|\binformation_schema\b`),
		},
	}

	return &defaultInspector{
		maxDecodePasses: maxDecodePasses,
		rules:           rules,
	}
}

func (ins *defaultInspector) Inspect(ctx context.Context, raw string) Decision {
	if err := ctx.Err(); err != nil {
		return Decision{Action: ActionAllow}
	}

	normalized, meta := normalizeInput(raw, ins.maxDecodePasses)

	for _, rule := range ins.rules {
		if rule.pattern.MatchString(normalized) {
			return Decision{
				Action:      ActionBlock,
				Stage:       "signature",
				AttackClass: rule.attackClass,
				RuleID:      rule.id,
				Confidence:  rule.confidence,
				Reason:      rule.reason,
				Normalized:  normalized,
			}
		}
	}

	if meta.SawNullByte && (meta.SawComments || meta.SawHex) {
		return Decision{
			Action:      ActionUncertain,
			Stage:       "normalization",
			AttackClass: "evasion",
			RuleID:      "SQLI-EVASION-001",
			Confidence:  0.60,
			Reason:      "obfuscated input with null bytes and SQL evasion markers",
			Normalized:  normalized,
		}
	}

	return Decision{
		Action:     ActionAllow,
		Stage:      "signature",
		Normalized: normalized,
	}
}

var (
	reInlineComment = regexp.MustCompile(`/\*[\s\S]*?\*/`)
	reHexLiteral    = regexp.MustCompile(`(?i)\b0x[0-9a-f]{4,}\b`)
	reWhitespace    = regexp.MustCompile(`\s+`)
)

func normalizeInput(raw string, maxPasses int) (string, NormMeta) {
	var meta NormMeta
	cur := raw

	for pass := 0; pass < maxPasses; pass++ {
		decoded, err := url.QueryUnescape(cur)
		if err != nil || decoded == cur {
			break
		}
		meta.DecodePasses++
		cur = decoded
	}

	if strings.ContainsRune(cur, '\x00') {
		meta.SawNullByte = true
		cur = strings.ReplaceAll(cur, "\x00", "")
	}

	if reInlineComment.MatchString(cur) {
		meta.SawComments = true
		cur = reInlineComment.ReplaceAllString(cur, " ")
	}

	if reHexLiteral.MatchString(cur) {
		meta.SawHex = true
	}

	cur = reWhitespace.ReplaceAllString(strings.TrimSpace(cur), " ")
	return cur, meta
}
