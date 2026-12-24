package tpot

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/schema"
)

func newTestAdapter() *TPotAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-tpot-01",
		DecoyTier:     4,
		SessionPrefix: "tpot",
	}, logger)
	return a
}

// -- translate tests ----------------------------------------------------------

func TestTranslate_CowrieLoginSuccess(t *testing.T) {
	a := newTestAdapter()

	hit := esHit{
		Source: map[string]any{
			"type":       "cowrie",
			"@timestamp": "2024-03-15T12:30:45.123Z",
			"src_ip":     "10.0.0.50",
			"src_port":   float64(33221),
			"eventid":    "cowrie.login.success",
			"username":   "root",
			"password":   "toor",
		},
		Index: "logstash-2024.03.15",
	}

	event, err := a.translate(hit)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "auth.attempt" {
		t.Errorf("EventType = %q, want %q", event.EventType, "auth.attempt")
	}
	if event.Severity != "medium" {
		t.Errorf("Severity = %q, want %q", event.Severity, "medium")
	}
	if event.SourceIP != "10.0.0.50" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "10.0.0.50")
	}
	if event.SourcePort != 33221 {
		t.Errorf("SourcePort = %d, want %d", event.SourcePort, 33221)
	}
	if event.Source.Decoy != "test-tpot-01" {
		t.Errorf("Source.Decoy = %q, want %q", event.Source.Decoy, "test-tpot-01")
	}
	if event.Source.Tier != 4 {
		t.Errorf("Source.Tier = %d, want %d", event.Source.Tier, 4)
	}
	if event.Data["accepted"] != true {
		t.Errorf("Data[accepted] = %v, want true", event.Data["accepted"])
	}
	if event.Data["username"] != "root" {
		t.Errorf("Data[username] = %v, want %q", event.Data["username"], "root")
	}
	if event.Data["protocol"] != "ssh" {
		t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], "ssh")
	}
}

func TestTranslate_HoneypotTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		hit          esHit
		wantType     string
		wantSeverity string
		wantNil      bool
		checkData    map[string]any
	}{
		{
			name: "cowrie_login_failed",
			hit: esHit{
				Source: map[string]any{
					"type":       "cowrie",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.1",
					"eventid":    "cowrie.login.failed",
					"username":   "admin",
					"password":   "admin",
				},
			},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
			checkData: map[string]any{
				"accepted": false,
				"username": "admin",
			},
		},
		{
			name: "cowrie_command_input",
			hit: esHit{
				Source: map[string]any{
					"type":       "cowrie",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.2",
					"eventid":    "cowrie.command.input",
					"input":      "whoami",
					"username":   "root",
				},
			},
			wantType:     "command.exec",
			wantSeverity: "medium",
			checkData: map[string]any{
				"command": "whoami",
			},
		},
		{
			name: "cowrie_file_download",
			hit: esHit{
				Source: map[string]any{
					"type":       "cowrie",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.3",
					"eventid":    "cowrie.session.file_download",
					"url":        "http://evil.com/payload",
					"shasum":     "abc123",
				},
			},
			wantType:     "file.access",
			wantSeverity: "high",
			checkData: map[string]any{
				"access_type": "download",
				"url":         "http://evil.com/payload",
				"sha256":      "abc123",
			},
		},
		{
			name: "cowrie_unknown_eventid",
			hit: esHit{
				Source: map[string]any{
					"type":       "cowrie",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.4",
					"eventid":    "cowrie.session.connect",
				},
			},
			wantType:     "connection",
			wantSeverity: "info",
		},
		{
			name: "dionaea_accept",
			hit: esHit{
				Source: map[string]any{
					"type":                "dionaea",
					"@timestamp":          "2024-01-01T00:00:00Z",
					"src_ip":              "10.0.0.5",
					"connection_type":     "accept",
					"dst_port":            float64(445),
					"connection_protocol": "smbd",
				},
			},
			wantType:     "connection",
			wantSeverity: "info",
			checkData: map[string]any{
				"protocol": "smbd",
			},
		},
		{
			name: "dionaea_other",
			hit: esHit{
				Source: map[string]any{
					"type":                "dionaea",
					"@timestamp":          "2024-01-01T00:00:00Z",
					"src_ip":              "10.0.0.6",
					"connection_type":     "reject",
					"connection_protocol": "httpd",
				},
			},
			wantType:     "connection",
			wantSeverity: "info",
			checkData: map[string]any{
				"connection_type": "reject",
			},
		},
		{
			name: "conpot",
			hit: esHit{
				Source: map[string]any{
					"type":       "conpot",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.7",
					"data_type":  "modbus",
					"request":    "read_holding_registers",
				},
			},
			wantType:     "connection",
			wantSeverity: "medium",
			checkData: map[string]any{
				"protocol":   "modbus",
				"ics_device": "conpot",
			},
		},
		{
			name: "honeytrap_generic",
			hit: esHit{
				Source: map[string]any{
					"type":       "honeytrap",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.8",
					"dst_port":   float64(8080),
				},
			},
			wantType:     "connection",
			wantSeverity: "info",
			checkData: map[string]any{
				"honeypot_type": "honeytrap",
			},
		},
		{
			name: "glutton_generic",
			hit: esHit{
				Source: map[string]any{
					"type":       "glutton",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.9",
					"dst_port":   float64(23),
				},
			},
			wantType:     "connection",
			wantSeverity: "info",
			checkData: map[string]any{
				"honeypot_type": "glutton",
			},
		},
		{
			name: "unknown_honeypot_generic",
			hit: esHit{
				Source: map[string]any{
					"type":       "some-new-honeypot",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.10",
					"dst_port":   float64(80),
				},
			},
			wantType:     "connection",
			wantSeverity: "info",
			checkData: map[string]any{
				"honeypot_type": "some-new-honeypot",
			},
		},
		{
			name: "heralding_auth",
			hit: esHit{
				Source: map[string]any{
					"type":       "heralding",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.11",
					"username":   "admin",
					"password":   "password123",
					"protocol":   "ftp",
					"dst_port":   float64(21),
				},
			},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
			checkData: map[string]any{
				"username": "admin",
				"password": "password123",
				"protocol": "ftp",
			},
		},
		{
			name: "mailoney_smtp",
			hit: esHit{
				Source: map[string]any{
					"type":       "mailoney",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.12",
					"sender":     "attacker@evil.com",
					"recipient":  "victim@target.com",
					"subject":    "Free money",
					"smtp_input": "EHLO evil.com",
				},
			},
			wantType:     "connection",
			wantSeverity: "medium",
			checkData: map[string]any{
				"protocol":  "smtp",
				"sender":    "attacker@evil.com",
				"recipient": "victim@target.com",
				"subject":   "Free money",
				"smtp_cmd":  "EHLO evil.com",
			},
		},
		{
			name: "rdpy_connection",
			hit: esHit{
				Source: map[string]any{
					"type":        "rdpy",
					"@timestamp":  "2024-01-01T00:00:00Z",
					"src_ip":      "10.0.0.13",
					"client_name": "DESKTOP-ABC",
					"width":       float64(1920),
					"height":      float64(1080),
					"dst_port":    float64(3389),
				},
			},
			wantType:     "connection",
			wantSeverity: "medium",
			checkData: map[string]any{
				"protocol":    "rdp",
				"client_name": "DESKTOP-ABC",
				"width":       1920,
				"height":      1080,
			},
		},
		{
			name: "tanner_web_attack",
			hit: esHit{
				Source: map[string]any{
					"type":       "tanner",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.14",
					"path":       "/admin/login.php",
					"method":     "POST",
					"payload":    "' OR 1=1 --",
					"user_agent": "sqlmap/1.5",
				},
			},
			wantType:     "connection",
			wantSeverity: "high",
			checkData: map[string]any{
				"protocol": "http",
				"path":     "/admin/login.php",
				"method":   "POST",
				"payload":  "' OR 1=1 --",
			},
		},
		{
			name: "adbhoney_command",
			hit: esHit{
				Source: map[string]any{
					"type":       "adbhoney",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.15",
					"input":      "shell:cat /etc/passwd",
				},
			},
			wantType:     "command.exec",
			wantSeverity: "high",
			checkData: map[string]any{
				"protocol": "adb",
				"command":  "shell:cat /etc/passwd",
			},
		},
		{
			name: "adbhoney_file_upload",
			hit: esHit{
				Source: map[string]any{
					"type":       "adbhoney",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.15",
					"input":      "push",
					"filename":   "/data/local/tmp/malware.apk",
				},
			},
			wantType:     "file.access",
			wantSeverity: "high",
			checkData: map[string]any{
				"protocol":    "adb",
				"filename":    "/data/local/tmp/malware.apk",
				"access_type": "upload",
			},
		},
		{
			name: "adbhoney_connection_only",
			hit: esHit{
				Source: map[string]any{
					"type":       "adbhoney",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.15",
				},
			},
			wantType:     "connection",
			wantSeverity: "medium",
			checkData: map[string]any{
				"protocol": "adb",
			},
		},
		{
			name: "elasticpot_probe",
			hit: esHit{
				Source: map[string]any{
					"type":       "elasticpot",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.16",
					"path":       "/_cat/indices",
					"method":     "GET",
				},
			},
			wantType:     "connection",
			wantSeverity: "medium",
			checkData: map[string]any{
				"query_path": "/_cat/indices",
				"method":     "GET",
				"honeypot":   "elasticpot",
			},
		},
		{
			name: "ciscoasa_event",
			hit: esHit{
				Source: map[string]any{
					"type":       "ciscoasa",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.17",
					"protocol":   "tcp",
					"dst_port":   float64(443),
					"event_type": "scan",
				},
			},
			wantType:     "connection",
			wantSeverity: "medium",
			checkData: map[string]any{
				"protocol":       "tcp",
				"honeypot":       "ciscoasa",
				"original_event": "scan",
			},
		},
		{
			name: "citrixhoneypot_event",
			hit: esHit{
				Source: map[string]any{
					"type":       "citrixhoneypot",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.18",
					"path":       "/vpn/../vpns/cfg/smb.conf",
					"method":     "GET",
					"user_agent": "Mozilla/5.0",
				},
			},
			wantType:     "connection",
			wantSeverity: "high",
			checkData: map[string]any{
				"protocol":   "http",
				"path":       "/vpn/../vpns/cfg/smb.conf",
				"honeypot":   "citrixhoneypot",
				"user_agent": "Mozilla/5.0",
			},
		},
		{
			name: "dicompot_event",
			hit: esHit{
				Source: map[string]any{
					"type":       "dicompot",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.19",
					"calling_ae": "SCANNER",
					"called_ae":  "PACS_SRV",
					"dst_port":   float64(11112),
					"event_type": "association",
				},
			},
			wantType:     "connection",
			wantSeverity: "high",
			checkData: map[string]any{
				"protocol":       "dicom",
				"calling_ae":     "SCANNER",
				"called_ae":      "PACS_SRV",
				"honeypot":       "dicompot",
				"original_event": "association",
			},
		},
		{
			name: "medpot_event",
			hit: esHit{
				Source: map[string]any{
					"type":       "medpot",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.20",
					"protocol":   "hl7",
					"data":       "MSH|^~\\&|",
					"dst_port":   float64(2575),
				},
			},
			wantType:     "connection",
			wantSeverity: "high",
			checkData: map[string]any{
				"protocol": "hl7",
				"data":     "MSH|^~\\&|",
				"honeypot": "medpot",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := a.translate(tt.hit)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if tt.wantNil {
				if event != nil {
					t.Fatalf("expected nil event, got %+v", event)
				}
				return
			}

			if event == nil {
				t.Fatal("expected event, got nil")
			}
			if event.EventType != tt.wantType {
				t.Errorf("EventType = %q, want %q", event.EventType, tt.wantType)
			}
			if event.Severity != tt.wantSeverity {
				t.Errorf("Severity = %q, want %q", event.Severity, tt.wantSeverity)
			}
			if event.Adapter.Name != "tpot" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "tpot")
			}

			for k, want := range tt.checkData {
				got, ok := event.Data[k]
				if !ok {
					t.Errorf("Data[%q] missing", k)
					continue
				}
				if got != want {
					t.Errorf("Data[%q] = %v (%T), want %v (%T)", k, got, got, want, want)
				}
			}
		})
	}
}

// -- Edge cases ---------------------------------------------------------------

func TestTranslate_EmptySource(t *testing.T) {
	a := newTestAdapter()

	hit := esHit{
		Source: map[string]any{},
	}
	event, err := a.translate(hit)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Empty type -> falls through to translateGeneric with empty string
	if event == nil {
		t.Fatal("expected event, got nil")
	}
	if event.EventType != "connection" {
		t.Errorf("EventType = %q, want %q", event.EventType, "connection")
	}
}

func TestTranslate_MissingTimestamp(t *testing.T) {
	a := newTestAdapter()

	hit := esHit{
		Source: map[string]any{
			"type":   "cowrie",
			"src_ip": "10.0.0.1",
		},
	}
	event, err := a.translate(hit)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}
	// Timestamp should be the default from NewEvent (approximately now)
	if event.Timestamp.IsZero() {
		t.Error("Timestamp should not be zero")
	}
}

func TestTranslate_InvalidTimestamp(t *testing.T) {
	a := newTestAdapter()

	hit := esHit{
		Source: map[string]any{
			"type":       "cowrie",
			"@timestamp": "not-a-timestamp",
			"src_ip":     "10.0.0.1",
		},
	}
	event, err := a.translate(hit)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}
	// Should still have a valid timestamp from NewEvent default
	if event.Timestamp.IsZero() {
		t.Error("Timestamp should not be zero even with invalid input")
	}
}

func TestTranslate_SessionIDFormat(t *testing.T) {
	a := newTestAdapter()

	hit := esHit{
		Source: map[string]any{
			"type":       "cowrie",
			"@timestamp": "2024-06-15T10:30:45.000Z",
			"src_ip":     "192.168.1.100",
			"eventid":    "cowrie.session.connect",
		},
	}
	event, err := a.translate(hit)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	// Session ID should follow the pattern: prefix-type-ip-timestamp
	expected := "tpot-cowrie-192.168.1.100-20240615-103045"
	if event.SessionID != expected {
		t.Errorf("SessionID = %q, want %q", event.SessionID, expected)
	}
}

func TestTranslate_NilSource(t *testing.T) {
	a := newTestAdapter()

	hit := esHit{
		Source: nil,
	}
	// This should panic or handle gracefully -- test that it doesn't crash
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("translate panicked with nil source: %v", r)
		}
	}()
	// nil map access will panic -- this tests the current behavior
	// In production code, you'd want to add a nil check
	_, _ = a.translate(hit)
}

// -- Helper function tests ----------------------------------------------------

func TestGetString(t *testing.T) {
	tests := []struct {
		name     string
		m        map[string]any
		key      string
		expected string
	}{
		{"present", map[string]any{"key": "value"}, "key", "value"},
		{"missing", map[string]any{"other": "value"}, "key", ""},
		{"wrong_type", map[string]any{"key": 42}, "key", ""},
		{"nil_value", map[string]any{"key": nil}, "key", ""},
		{"empty_string", map[string]any{"key": ""}, "key", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getString(tt.m, tt.key)
			if got != tt.expected {
				t.Errorf("getString(%v, %q) = %q, want %q", tt.m, tt.key, got, tt.expected)
			}
		})
	}
}

func TestGetInt(t *testing.T) {
	tests := []struct {
		name     string
		m        map[string]any
		key      string
		expected int
	}{
		{"float64", map[string]any{"key": float64(42)}, "key", 42},
		{"missing", map[string]any{"other": float64(1)}, "key", 0},
		{"wrong_type_string", map[string]any{"key": "42"}, "key", 0},
		{"nil_value", map[string]any{"key": nil}, "key", 0},
		{"zero", map[string]any{"key": float64(0)}, "key", 0},
		{"negative", map[string]any{"key": float64(-1)}, "key", -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getInt(tt.m, tt.key)
			if got != tt.expected {
				t.Errorf("getInt(%v, %q) = %d, want %d", tt.m, tt.key, got, tt.expected)
			}
		})
	}
}

// -- Constructor and config tests ---------------------------------------------

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)

	if a.common.SessionPrefix != "tpot" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "tpot")
	}
}

func TestNew_CustomSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "custom-tpot",
	}, logger)

	if a.common.SessionPrefix != "custom-tpot" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "custom-tpot")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.ElasticsearchURL != "http://localhost:64298" {
		t.Errorf("ElasticsearchURL = %q, want %q", cfg.ElasticsearchURL, "http://localhost:64298")
	}
	if cfg.IndexPattern != "logstash-*" {
		t.Errorf("IndexPattern = %q, want %q", cfg.IndexPattern, "logstash-*")
	}
	if cfg.PollInterval != 5*time.Second {
		t.Errorf("PollInterval = %v, want %v", cfg.PollInterval, 5*time.Second)
	}
	if cfg.HoneypotFilter != nil {
		t.Errorf("HoneypotFilter = %v, want nil", cfg.HoneypotFilter)
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "tpot" {
		t.Errorf("Name() = %q, want %q", a.Name(), "tpot")
	}
}

// -- HealthCheck tests --------------------------------------------------------

func TestHealthCheck_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_cluster/health" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"green"}`))
	}))
	defer srv.Close()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cfg := DefaultConfig()
	cfg.ElasticsearchURL = srv.URL
	a := New(cfg, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)

	if err := a.HealthCheck(context.Background()); err != nil {
		t.Errorf("HealthCheck() = %v, want nil", err)
	}
}

func TestHealthCheck_Failure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cfg := DefaultConfig()
	cfg.ElasticsearchURL = srv.URL
	a := New(cfg, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)

	err := a.HealthCheck(context.Background())
	if err == nil {
		t.Error("HealthCheck() = nil, want error for 503 response")
	}
	if !strings.Contains(err.Error(), "503") {
		t.Errorf("error should contain status code 503, got: %v", err)
	}
}

func TestHealthCheck_ConnectionRefused(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cfg := DefaultConfig()
	cfg.ElasticsearchURL = "http://localhost:1" // nothing listens here
	a := New(cfg, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)

	err := a.HealthCheck(context.Background())
	if err == nil {
		t.Error("HealthCheck() = nil, want error for connection refused")
	}
}

// -- ES query building tests --------------------------------------------------

func TestBuildQuery_NoFilter(t *testing.T) {
	a := newTestAdapter()
	a.lastTimestamp = time.Date(2024, 3, 15, 12, 0, 0, 0, time.UTC)

	body, err := a.buildQuery()
	if err != nil {
		t.Fatalf("buildQuery() error: %v", err)
	}

	var query map[string]any
	if err := json.Unmarshal(body, &query); err != nil {
		t.Fatalf("failed to parse query JSON: %v", err)
	}

	// Check size
	size, ok := query["size"].(float64)
	if !ok || int(size) != 500 {
		t.Errorf("size = %v, want 500", query["size"])
	}

	// Check sort
	sortArr, ok := query["sort"].([]any)
	if !ok || len(sortArr) != 1 {
		t.Fatalf("sort should have 1 element, got %v", query["sort"])
	}
	sortMap, ok := sortArr[0].(map[string]any)
	if !ok {
		t.Fatal("sort[0] should be a map")
	}
	if sortMap["@timestamp"] != "asc" {
		t.Errorf("sort = %v, want @timestamp:asc", sortMap)
	}

	// Check query structure
	boolClause := query["query"].(map[string]any)["bool"].(map[string]any)
	mustArr := boolClause["must"].([]any)
	if len(mustArr) != 1 {
		t.Fatalf("must should have 1 clause, got %d", len(mustArr))
	}

	rangeClause := mustArr[0].(map[string]any)["range"].(map[string]any)
	tsClause := rangeClause["@timestamp"].(map[string]any)
	gt := tsClause["gt"].(string)
	if !strings.Contains(gt, "2024-03-15") {
		t.Errorf("gt timestamp = %q, should contain 2024-03-15", gt)
	}

	// No filter clause when HoneypotFilter is nil
	if _, ok := boolClause["filter"]; ok {
		t.Error("filter should not be present when HoneypotFilter is nil")
	}
}

func TestBuildQuery_WithFilter(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cfg := DefaultConfig()
	cfg.HoneypotFilter = []string{"cowrie", "dionaea"}
	a := New(cfg, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)
	a.lastTimestamp = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

	body, err := a.buildQuery()
	if err != nil {
		t.Fatalf("buildQuery() error: %v", err)
	}

	var query map[string]any
	if err := json.Unmarshal(body, &query); err != nil {
		t.Fatalf("failed to parse query JSON: %v", err)
	}

	boolClause := query["query"].(map[string]any)["bool"].(map[string]any)
	filterArr, ok := boolClause["filter"].([]any)
	if !ok {
		t.Fatal("filter should be present when HoneypotFilter is set")
	}
	if len(filterArr) != 1 {
		t.Fatalf("filter should have 1 element, got %d", len(filterArr))
	}
	termsClause := filterArr[0].(map[string]any)["terms"].(map[string]any)
	typeArr := termsClause["type"].([]any)
	if len(typeArr) != 2 {
		t.Fatalf("type filter should have 2 entries, got %d", len(typeArr))
	}
	if typeArr[0] != "cowrie" || typeArr[1] != "dionaea" {
		t.Errorf("type filter = %v, want [cowrie, dionaea]", typeArr)
	}
}

// -- queryNewEvents with mock ES server ---------------------------------------

func TestQueryNewEvents_Success(t *testing.T) {
	esResponse := map[string]any{
		"hits": map[string]any{
			"hits": []map[string]any{
				{
					"_index": "logstash-2024.03.15",
					"_source": map[string]any{
						"type":       "cowrie",
						"@timestamp": "2024-03-15T12:30:00Z",
						"src_ip":     "10.0.0.1",
						"eventid":    "cowrie.login.success",
					},
				},
				{
					"_index": "logstash-2024.03.15",
					"_source": map[string]any{
						"type":       "dionaea",
						"@timestamp": "2024-03-15T12:31:00Z",
						"src_ip":     "10.0.0.2",
					},
				},
			},
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/_search") {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(esResponse)
	}))
	defer srv.Close()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cfg := DefaultConfig()
	cfg.ElasticsearchURL = srv.URL
	a := New(cfg, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)
	a.lastTimestamp = time.Date(2024, 3, 15, 12, 0, 0, 0, time.UTC)

	hits, err := a.queryNewEvents(context.Background())
	if err != nil {
		t.Fatalf("queryNewEvents() error: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("got %d hits, want 2", len(hits))
	}
	if getString(hits[0].Source, "type") != "cowrie" {
		t.Errorf("hit[0] type = %q, want cowrie", getString(hits[0].Source, "type"))
	}

	// lastTimestamp should be updated to the last hit's timestamp
	expected := time.Date(2024, 3, 15, 12, 31, 0, 0, time.UTC)
	if !a.lastTimestamp.Equal(expected) {
		t.Errorf("lastTimestamp = %v, want %v", a.lastTimestamp, expected)
	}
}

func TestQueryNewEvents_EmptyResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"hits":{"hits":[]}}`))
	}))
	defer srv.Close()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cfg := DefaultConfig()
	cfg.ElasticsearchURL = srv.URL
	a := New(cfg, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)
	origTs := a.lastTimestamp

	hits, err := a.queryNewEvents(context.Background())
	if err != nil {
		t.Fatalf("queryNewEvents() error: %v", err)
	}
	if len(hits) != 0 {
		t.Errorf("got %d hits, want 0", len(hits))
	}
	// lastTimestamp should not change on empty response
	if !a.lastTimestamp.Equal(origTs) {
		t.Errorf("lastTimestamp changed on empty response")
	}
}

func TestQueryNewEvents_ESError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"cluster down"}`))
	}))
	defer srv.Close()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cfg := DefaultConfig()
	cfg.ElasticsearchURL = srv.URL
	a := New(cfg, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)

	_, err := a.queryNewEvents(context.Background())
	if err == nil {
		t.Error("queryNewEvents() = nil, want error for 500 response")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("error should contain status code, got: %v", err)
	}
}

// -- Checkpoint tests ---------------------------------------------------------

func TestCheckpoint_WriteAndRead(t *testing.T) {
	dir := t.TempDir()
	cpPath := filepath.Join(dir, "tpot_checkpoint")

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cfg := DefaultConfig()
	cfg.CheckpointPath = cpPath
	a := New(cfg, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)

	// Set a known timestamp and write checkpoint
	ts := time.Date(2024, 6, 15, 10, 30, 0, 0, time.UTC)
	a.lastTimestamp = ts

	if err := a.writeCheckpoint(); err != nil {
		t.Fatalf("writeCheckpoint() error: %v", err)
	}

	// File should exist and contain the timestamp
	data, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatalf("reading checkpoint file: %v", err)
	}
	if !strings.Contains(string(data), "2024-06-15") {
		t.Errorf("checkpoint file content = %q, should contain 2024-06-15", string(data))
	}

	// Read it back
	readTs, err := a.readCheckpoint()
	if err != nil {
		t.Fatalf("readCheckpoint() error: %v", err)
	}
	if !readTs.Equal(ts) {
		t.Errorf("readCheckpoint() = %v, want %v", readTs, ts)
	}
}

func TestCheckpoint_MissingFile(t *testing.T) {
	dir := t.TempDir()
	cpPath := filepath.Join(dir, "nonexistent_checkpoint")

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cfg := DefaultConfig()
	cfg.CheckpointPath = cpPath
	a := New(cfg, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)

	_, err := a.readCheckpoint()
	if err == nil {
		t.Error("readCheckpoint() should fail for missing file")
	}
}

func TestCheckpoint_InvalidContent(t *testing.T) {
	dir := t.TempDir()
	cpPath := filepath.Join(dir, "bad_checkpoint")
	if err := os.WriteFile(cpPath, []byte("not-a-timestamp"), 0o600); err != nil {
		t.Fatalf("writing test file: %v", err)
	}

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cfg := DefaultConfig()
	cfg.CheckpointPath = cpPath
	a := New(cfg, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)

	_, err := a.readCheckpoint()
	if err == nil {
		t.Error("readCheckpoint() should fail for invalid timestamp")
	}
}

func TestNew_RestoresCheckpoint(t *testing.T) {
	dir := t.TempDir()
	cpPath := filepath.Join(dir, "tpot_checkpoint")

	ts := time.Date(2024, 3, 10, 8, 0, 0, 0, time.UTC)
	if err := os.WriteFile(cpPath, []byte(ts.Format(time.RFC3339Nano)), 0o600); err != nil {
		t.Fatalf("writing checkpoint: %v", err)
	}

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cfg := DefaultConfig()
	cfg.CheckpointPath = cpPath
	a := New(cfg, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)

	if !a.lastTimestamp.Equal(ts) {
		t.Errorf("lastTimestamp = %v, want %v (restored from checkpoint)", a.lastTimestamp, ts)
	}
}

func TestQueryNewEvents_WritesCheckpoint(t *testing.T) {
	esResponse := `{"hits":{"hits":[{"_index":"logstash-2024.03.15","_source":{"type":"cowrie","@timestamp":"2024-03-15T12:30:00Z","src_ip":"10.0.0.1"}}]}}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(esResponse))
	}))
	defer srv.Close()

	dir := t.TempDir()
	cpPath := filepath.Join(dir, "tpot_checkpoint")

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cfg := DefaultConfig()
	cfg.ElasticsearchURL = srv.URL
	cfg.CheckpointPath = cpPath
	a := New(cfg, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)

	_, err := a.queryNewEvents(context.Background())
	if err != nil {
		t.Fatalf("queryNewEvents() error: %v", err)
	}

	// Checkpoint file should have been written
	data, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatalf("checkpoint file should exist after query: %v", err)
	}
	if !strings.Contains(string(data), "2024-03-15") {
		t.Errorf("checkpoint = %q, want timestamp containing 2024-03-15", string(data))
	}
}

// -- NATS subject tests -------------------------------------------------------

func TestTranslate_NATSSubject(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name        string
		hit         esHit
		wantSubject string
	}{
		{
			name: "cowrie_auth",
			hit: esHit{
				Source: map[string]any{
					"type":       "cowrie",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.1",
					"eventid":    "cowrie.login.success",
				},
			},
			wantSubject: "cicdecoy.decoy.events.test-tpot-01.auth.attempt",
		},
		{
			name: "dionaea_connection",
			hit: esHit{
				Source: map[string]any{
					"type":            "dionaea",
					"@timestamp":      "2024-01-01T00:00:00Z",
					"src_ip":          "10.0.0.2",
					"connection_type": "accept",
				},
			},
			wantSubject: "cicdecoy.decoy.events.test-tpot-01.connection",
		},
		{
			name: "conpot_connection",
			hit: esHit{
				Source: map[string]any{
					"type":       "conpot",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.3",
				},
			},
			wantSubject: "cicdecoy.decoy.events.test-tpot-01.connection",
		},
		{
			name: "heralding_auth",
			hit: esHit{
				Source: map[string]any{
					"type":       "heralding",
					"@timestamp": "2024-01-01T00:00:00Z",
					"src_ip":     "10.0.0.11",
					"username":   "admin",
					"password":   "pass",
					"protocol":   "ssh",
				},
			},
			wantSubject: "cicdecoy.decoy.events.test-tpot-01.auth.attempt",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := a.translate(tt.hit)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if event == nil {
				t.Fatal("expected event, got nil")
			}
			got := event.NATSSubject()
			if got != tt.wantSubject {
				t.Errorf("NATSSubject() = %q, want %q", got, tt.wantSubject)
			}
		})
	}
}

// -- Verify all events satisfy the schema contract ----------------------------

func TestTranslate_SchemaContract(t *testing.T) {
	a := newTestAdapter()

	hits := []esHit{
		{Source: map[string]any{"type": "cowrie", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.4", "eventid": "cowrie.login.success"}},
		{Source: map[string]any{"type": "dionaea", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.5", "connection_type": "accept"}},
		{Source: map[string]any{"type": "conpot", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.6"}},
		{Source: map[string]any{"type": "honeytrap", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.7"}},
		{Source: map[string]any{"type": "heralding", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.8", "username": "root", "protocol": "ssh"}},
		{Source: map[string]any{"type": "mailoney", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.9"}},
		{Source: map[string]any{"type": "rdpy", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.10"}},
		{Source: map[string]any{"type": "tanner", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.11", "path": "/"}},
		{Source: map[string]any{"type": "adbhoney", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.12"}},
		{Source: map[string]any{"type": "elasticpot", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.13"}},
		{Source: map[string]any{"type": "ciscoasa", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.14"}},
		{Source: map[string]any{"type": "citrixhoneypot", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.15"}},
		{Source: map[string]any{"type": "dicompot", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.16"}},
		{Source: map[string]any{"type": "medpot", "@timestamp": "2024-01-01T00:00:00Z", "src_ip": "1.2.3.17"}},
	}

	validEventTypes := map[string]bool{
		"connection":           true,
		"auth.attempt":         true,
		"auth.success":         true,
		"auth.failure":         true,
		"command.exec":         true,
		"file.access":          true,
		"alert":                true,
		"honeytoken.triggered": true,
		"session.closed":       true,
	}

	validSeverities := map[string]bool{
		"info": true, "low": true, "medium": true, "high": true, "critical": true,
	}

	for i, hit := range hits {
		t.Run(getString(hit.Source, "type"), func(t *testing.T) {
			event, err := a.translate(hit)
			if err != nil {
				t.Fatalf("hit %d: unexpected error: %v", i, err)
			}
			if event == nil {
				t.Fatalf("hit %d: expected event", i)
			}

			// Every event must have these fields
			if event.EventID == "" {
				t.Error("EventID is empty")
			}
			if event.Version != "1.0" {
				t.Errorf("Version = %q, want %q", event.Version, "1.0")
			}
			if event.Timestamp.IsZero() {
				t.Error("Timestamp is zero")
			}
			if event.Source.Decoy == "" {
				t.Error("Source.Decoy is empty")
			}
			if event.SessionID == "" {
				t.Error("SessionID is empty")
			}
			if !validEventTypes[event.EventType] {
				t.Errorf("EventType %q is not a valid CI/CDecoy event type", event.EventType)
			}
			if !validSeverities[event.Severity] {
				t.Errorf("Severity %q is not a valid severity", event.Severity)
			}
			if event.Data == nil {
				t.Error("Data is nil")
			}

			// Must serialize to valid JSON
			_, err = event.JSON()
			if err != nil {
				t.Errorf("JSON() failed: %v", err)
			}
		})
	}
}

// -- translateCowrie directly -------------------------------------------------

func TestTranslateCowrie_AllEventIDs(t *testing.T) {
	a := newTestAdapter()
	base := schema.NewEvent("tpot", "test-tpot-01", 4)

	tests := []struct {
		name     string
		eventID  string
		wantType string
	}{
		{"login_success", "cowrie.login.success", "auth.attempt"},
		{"login_failed", "cowrie.login.failed", "auth.attempt"},
		{"command_input", "cowrie.command.input", "command.exec"},
		{"file_download", "cowrie.session.file_download", "file.access"},
		{"session_connect", "cowrie.session.connect", "connection"},
		{"client_version", "cowrie.client.version", "connection"},
		{"unknown", "cowrie.some.other.event", "connection"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := map[string]any{
				"eventid": tt.eventID,
			}
			event, err := a.translateCowrie(base, src)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if event == nil {
				t.Fatal("expected event, got nil")
			}
			if event.EventType != tt.wantType {
				t.Errorf("EventType = %q, want %q", event.EventType, tt.wantType)
			}
		})
	}
}

// -- Specific translator tests ------------------------------------------------

func TestTranslateHeralding(t *testing.T) {
	a := newTestAdapter()
	base := schema.NewEvent("tpot", "test-tpot-01", 4)
	src := map[string]any{
		"username": "admin",
		"password": "hunter2",
		"protocol": "ssh",
		"dst_port": float64(22),
	}
	event, err := a.translateHeralding(base, src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "auth.attempt" {
		t.Errorf("EventType = %q, want auth.attempt", event.EventType)
	}
	if event.Data["username"] != "admin" {
		t.Errorf("Data[username] = %v, want admin", event.Data["username"])
	}
	if event.Data["protocol"] != "ssh" {
		t.Errorf("Data[protocol] = %v, want ssh", event.Data["protocol"])
	}
}

func TestTranslateMailoney(t *testing.T) {
	a := newTestAdapter()
	base := schema.NewEvent("tpot", "test-tpot-01", 4)
	src := map[string]any{
		"sender":     "spammer@evil.com",
		"recipient":  "victim@target.com",
		"subject":    "You won!",
		"smtp_input": "MAIL FROM:<spammer@evil.com>",
	}
	event, err := a.translateMailoney(base, src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "connection" {
		t.Errorf("EventType = %q, want connection", event.EventType)
	}
	if event.Data["protocol"] != "smtp" {
		t.Errorf("Data[protocol] = %v, want smtp", event.Data["protocol"])
	}
	if event.Data["sender"] != "spammer@evil.com" {
		t.Errorf("Data[sender] = %v", event.Data["sender"])
	}
}

func TestTranslateRdpy(t *testing.T) {
	a := newTestAdapter()
	base := schema.NewEvent("tpot", "test-tpot-01", 4)
	src := map[string]any{
		"client_name": "WORKSTATION",
		"width":       float64(1920),
		"height":      float64(1080),
		"dst_port":    float64(3389),
	}
	event, err := a.translateRdpy(base, src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.Data["protocol"] != "rdp" {
		t.Errorf("Data[protocol] = %v, want rdp", event.Data["protocol"])
	}
	if event.Data["client_name"] != "WORKSTATION" {
		t.Errorf("Data[client_name] = %v, want WORKSTATION", event.Data["client_name"])
	}
	if event.Data["width"] != 1920 {
		t.Errorf("Data[width] = %v, want 1920", event.Data["width"])
	}
}

func TestTranslateTanner(t *testing.T) {
	a := newTestAdapter()
	base := schema.NewEvent("tpot", "test-tpot-01", 4)
	src := map[string]any{
		"path":       "/login",
		"method":     "POST",
		"payload":    "admin' OR 1=1--",
		"user_agent": "sqlmap",
	}
	event, err := a.translateTanner(base, src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.Severity != "high" {
		t.Errorf("Severity = %q, want high", event.Severity)
	}
	if event.Data["path"] != "/login" {
		t.Errorf("Data[path] = %v, want /login", event.Data["path"])
	}
	if event.Data["payload"] != "admin' OR 1=1--" {
		t.Errorf("Data[payload] = %v", event.Data["payload"])
	}
}

func TestTranslateAdbhoney_Command(t *testing.T) {
	a := newTestAdapter()
	base := schema.NewEvent("tpot", "test-tpot-01", 4)
	src := map[string]any{
		"input": "shell:id",
	}
	event, err := a.translateAdbhoney(base, src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "command.exec" {
		t.Errorf("EventType = %q, want command.exec", event.EventType)
	}
	if event.Data["command"] != "shell:id" {
		t.Errorf("Data[command] = %v", event.Data["command"])
	}
}

func TestTranslateAdbhoney_FileUpload(t *testing.T) {
	a := newTestAdapter()
	base := schema.NewEvent("tpot", "test-tpot-01", 4)
	src := map[string]any{
		"input":    "push",
		"filename": "/sdcard/malware.apk",
	}
	event, err := a.translateAdbhoney(base, src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "file.access" {
		t.Errorf("EventType = %q, want file.access", event.EventType)
	}
	if event.Data["filename"] != "/sdcard/malware.apk" {
		t.Errorf("Data[filename] = %v", event.Data["filename"])
	}
}

func TestTranslateElasticpot(t *testing.T) {
	a := newTestAdapter()
	base := schema.NewEvent("tpot", "test-tpot-01", 4)
	src := map[string]any{
		"path":   "/_search",
		"method": "POST",
	}
	event, err := a.translateElasticpot(base, src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.Data["query_path"] != "/_search" {
		t.Errorf("Data[query_path] = %v, want /_search", event.Data["query_path"])
	}
	if event.Data["honeypot"] != "elasticpot" {
		t.Errorf("Data[honeypot] = %v, want elasticpot", event.Data["honeypot"])
	}
}

func TestTranslateCiscoasa(t *testing.T) {
	a := newTestAdapter()
	base := schema.NewEvent("tpot", "test-tpot-01", 4)
	src := map[string]any{
		"protocol":   "tcp",
		"dst_port":   float64(443),
		"event_type": "exploit",
	}
	event, err := a.translateCiscoasa(base, src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.Data["honeypot"] != "ciscoasa" {
		t.Errorf("Data[honeypot] = %v, want ciscoasa", event.Data["honeypot"])
	}
	if event.Data["original_event"] != "exploit" {
		t.Errorf("Data[original_event] = %v, want exploit", event.Data["original_event"])
	}
}

func TestTranslateCitrixhoneypot(t *testing.T) {
	a := newTestAdapter()
	base := schema.NewEvent("tpot", "test-tpot-01", 4)
	src := map[string]any{
		"path":       "/vpn/../vpns/cfg/smb.conf",
		"method":     "GET",
		"user_agent": "curl/7.68",
	}
	event, err := a.translateCitrixhoneypot(base, src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.Severity != "high" {
		t.Errorf("Severity = %q, want high", event.Severity)
	}
	if event.Data["path"] != "/vpn/../vpns/cfg/smb.conf" {
		t.Errorf("Data[path] = %v", event.Data["path"])
	}
}

func TestTranslateDicompot(t *testing.T) {
	a := newTestAdapter()
	base := schema.NewEvent("tpot", "test-tpot-01", 4)
	src := map[string]any{
		"calling_ae": "SCANNER",
		"called_ae":  "PACS",
		"dst_port":   float64(11112),
		"event_type": "association",
	}
	event, err := a.translateDicompot(base, src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.Severity != "high" {
		t.Errorf("Severity = %q, want high", event.Severity)
	}
	if event.Data["calling_ae"] != "SCANNER" {
		t.Errorf("Data[calling_ae] = %v, want SCANNER", event.Data["calling_ae"])
	}
	if event.Data["protocol"] != "dicom" {
		t.Errorf("Data[protocol] = %v, want dicom", event.Data["protocol"])
	}
}

func TestTranslateMedpot(t *testing.T) {
	a := newTestAdapter()
	base := schema.NewEvent("tpot", "test-tpot-01", 4)
	src := map[string]any{
		"protocol": "hl7",
		"data":     "MSH|^~\\&|",
		"dst_port": float64(2575),
	}
	event, err := a.translateMedpot(base, src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.Severity != "high" {
		t.Errorf("Severity = %q, want high", event.Severity)
	}
	if event.Data["protocol"] != "hl7" {
		t.Errorf("Data[protocol] = %v, want hl7", event.Data["protocol"])
	}
	if event.Data["honeypot"] != "medpot" {
		t.Errorf("Data[honeypot] = %v, want medpot", event.Data["honeypot"])
	}
}
