package caddysqli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestCaddyModuleInfo(t *testing.T) {
	var m SQLiBlocker
	info := m.CaddyModule()
	if info.ID != "http.handlers.sqli_blocker" {
		t.Fatalf("unexpected module ID: got %q, want %q", info.ID, "http.handlers.sqli_blocker")
	}
	if _, ok := info.New().(*SQLiBlocker); !ok {
		t.Fatalf("New() did not return *SQLiBlocker")
	}
}

func TestUnmarshalCaddyfile(t *testing.T) {
	input := `sqli_blocker {
		mode monitor
		max_body_bytes 2048
		audit_log_path /tmp/sqli-audit.log
		max_decode_passes 5
		excluded_paths /healthz /metrics*
	}`
	d := caddyfile.NewTestDispenser(input)
	var m SQLiBlocker
	if err := m.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile failed: %v", err)
	}
	if m.Mode != ModeMonitor {
		t.Errorf("Mode = %q, want %q", m.Mode, ModeMonitor)
	}
	if m.MaxBodyBytes != 2048 {
		t.Errorf("MaxBodyBytes = %d, want 2048", m.MaxBodyBytes)
	}
	if m.AuditLogPath != "/tmp/sqli-audit.log" {
		t.Errorf("AuditLogPath = %q, want /tmp/sqli-audit.log", m.AuditLogPath)
	}
	if m.MaxDecodePasses != 5 {
		t.Errorf("MaxDecodePasses = %d, want 5", m.MaxDecodePasses)
	}
	if len(m.ExcludedPaths) != 2 || m.ExcludedPaths[0] != "/healthz" || m.ExcludedPaths[1] != "/metrics*" {
		t.Errorf("ExcludedPaths = %v, want [/healthz /metrics*]", m.ExcludedPaths)
	}
}

func TestProvisionDefaultsAndValidate(t *testing.T) {
	var m SQLiBlocker
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}
	defer func() { _ = m.Cleanup() }()

	if m.Mode != ModeEnforce {
		t.Errorf("default Mode = %q, want %q", m.Mode, ModeEnforce)
	}
	if m.MaxBodyBytes != DefaultMaxBodyBytes {
		t.Errorf("default MaxBodyBytes = %d, want %d", m.MaxBodyBytes, DefaultMaxBodyBytes)
	}
	if m.MaxDecodePasses != DefaultMaxDecodePasses {
		t.Errorf("default MaxDecodePasses = %d, want %d", m.MaxDecodePasses, DefaultMaxDecodePasses)
	}
	if err := m.Validate(); err != nil {
		t.Errorf("Validate failed on defaults: %v", err)
	}

	bad := SQLiBlocker{Config: Config{Mode: "invalid", MaxBodyBytes: 10, MaxDecodePasses: 1}}
	if err := bad.Validate(); err == nil {
		t.Errorf("expected Validate error for invalid mode")
	}
}

func TestServeHTTP_EnforceAndMonitor(t *testing.T) {
	nextOK := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return nil
	})

	t.Run("enforce blocks sqli with 403 JSON", func(t *testing.T) {
		m := &SQLiBlocker{}
		if err := m.Provision(caddy.Context{}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = m.Cleanup() }()

		req := httptest.NewRequest(http.MethodGet, "/search?q=1%20UNION%20SELECT%20username,password%20FROM%20users", nil)
		rec := httptest.NewRecorder()
		if err := m.ServeHTTP(rec, req, nextOK); err != nil {
			t.Fatalf("ServeHTTP error: %v", err)
		}
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
			t.Errorf("Content-Type = %q, want application/json", ct)
		}
		var body forbiddenResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid JSON response: %v", err)
		}
		if body.Error != "forbidden" || body.RuleID == "" {
			t.Errorf("unexpected JSON body: %+v", body)
		}
	})

	t.Run("enforce allows benign request and preserves body", func(t *testing.T) {
		m := &SQLiBlocker{Config: Config{MaxBodyBytes: 16}}
		if err := m.Provision(caddy.Context{}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = m.Cleanup() }()

		payload := "hello=world&note=this_is_longer_than_16_bytes"
		var downstreamBody string
		echoNext := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			b, err := io.ReadAll(r.Body)
			if err != nil {
				return err
			}
			downstreamBody = string(b)
			w.WriteHeader(http.StatusOK)
			return nil
		})

		req := httptest.NewRequest(http.MethodPost, "/submit", bytes.NewBufferString(payload))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		if err := m.ServeHTTP(rec, req, echoNext); err != nil {
			t.Fatalf("ServeHTTP error: %v", err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if downstreamBody != payload {
			t.Fatalf("downstream body = %q, want %q", downstreamBody, payload)
		}
	})

	t.Run("excluded paths bypass inspection", func(t *testing.T) {
		m := &SQLiBlocker{Config: Config{ExcludedPaths: []string{"/healthz", "/internal/*"}}}
		if err := m.Provision(caddy.Context{}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = m.Cleanup() }()

		req := httptest.NewRequest(http.MethodGet, "/internal/diag?q=1%20OR%201=1", nil)
		rec := httptest.NewRecorder()
		if err := m.ServeHTTP(rec, req, nextOK); err != nil {
			t.Fatalf("ServeHTTP error: %v", err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
	})

	t.Run("monitor mode allows request and writes audit log", func(t *testing.T) {
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		m := &SQLiBlocker{
			Config: Config{
				Mode:         ModeMonitor,
				AuditLogPath: auditPath,
			},
		}
		if err := m.Provision(caddy.Context{}); err != nil {
			t.Fatal(err)
		}

		req := httptest.NewRequest(http.MethodGet, "/items?id=1;DROP%20TABLE%20users", nil)
		rec := httptest.NewRecorder()
		if err := m.ServeHTTP(rec, req, nextOK); err != nil {
			t.Fatalf("ServeHTTP error: %v", err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 in monitor mode", rec.Code)
		}
		if err := m.Cleanup(); err != nil {
			t.Fatalf("Cleanup error: %v", err)
		}

		data, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("reading audit log: %v", err)
		}
		if !strings.Contains(string(data), "SQLI-STACKED-001") {
			t.Errorf("audit log missing expected rule ID: %s", string(data))
		}
	})
}
