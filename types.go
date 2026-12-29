package caddysqli

import "context"

// Action represents the outcome of inspecting a request input.
type Action string

const (
	// ActionAllow indicates the input is benign and the request may proceed.
	ActionAllow Action = "allow"
	// ActionBlock indicates SQL injection was detected with high confidence.
	ActionBlock Action = "block"
	// ActionUncertain indicates suspicious characteristics that do not meet the block threshold.
	ActionUncertain Action = "uncertain"
)

// Operation modes for the SQLiBlocker middleware.
const (
	ModeEnforce = "enforce"
	ModeMonitor = "monitor"
)

// Default configuration values.
const (
	DefaultMaxBodyBytes    int64 = 1048576 // 1 MiB
	DefaultMaxDecodePasses int   = 3
)

// Decision captures the inspection verdict and diagnostic metadata for a single input.
type Decision struct {
	Action      Action  `json:"action"`
	Stage       string  `json:"stage,omitempty"`
	AttackClass string  `json:"attack_class,omitempty"`
	RuleID      string  `json:"rule_id,omitempty"`
	Confidence  float64 `json:"confidence,omitempty"`
	Reason      string  `json:"reason,omitempty"`
	Normalized  string  `json:"normalized,omitempty"`
}

// Config holds the user-configurable settings for SQLiBlocker.
type Config struct {
	// Mode controls enforcement: "enforce" blocks with HTTP 403, "monitor" logs only.
	// Defaults to "enforce".
	Mode string `json:"mode,omitempty"`
	// MaxBodyBytes caps how many bytes of a request body are inspected.
	// Defaults to 1048576 (1 MiB).
	MaxBodyBytes int64 `json:"max_body_bytes,omitempty"`
	// AuditLogPath is an optional file path for JSON-lines audit events.
	AuditLogPath string `json:"audit_log_path,omitempty"`
	// MaxDecodePasses caps iterative decoding passes during normalization.
	// Defaults to 3.
	MaxDecodePasses int `json:"max_decode_passes,omitempty"`
	// ExcludedPaths lists URL path prefixes or exact paths exempt from inspection.
	ExcludedPaths []string `json:"excluded_paths,omitempty"`
}

// Field represents an extracted HTTP request input to be inspected.
type Field struct {
	Source string `json:"source"`
	Key    string `json:"key"`
	Value  string `json:"value"`
}

// NormMeta records normalization observations gathered while canonicalizing an input.
type NormMeta struct {
	DecodePasses int  `json:"decode_passes"`
	SawComments  bool `json:"saw_comments"`
	SawHex       bool `json:"saw_hex"`
	SawNullByte  bool `json:"saw_null_byte"`
}

// Inspector evaluates a raw input string and returns an inspection Decision.
type Inspector interface {
	Inspect(ctx context.Context, raw string) Decision
}
