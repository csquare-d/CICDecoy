package qhoneypots

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/checkpoint"
	"github.com/cicdecoy/adapters/pkg/schema"
)

func newTestAdapter() *QHoneypotsAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-qhoneypots-01",
		DecoyTier:     2,
		SessionPrefix: "qhoneypots",
	}, logger)
}

func TestTranslate_LoginAction(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(qhoneypotsEvent{
		Timestamp: "2026-01-15T10:30:10",
		Server:    "postgres_server",
		Action:    "login",
		SrcIP:     "192.168.1.100",
		SrcPort:   45678,
		Data: map[string]any{
			"username": "postgres",
			"password": "postgres",
			"database": "template1",
		},
	})

	event, err := a.translate(raw)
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
	if event.SourceIP != "192.168.1.100" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "192.168.1.100")
	}
	if event.Data["username"] != "postgres" {
		t.Errorf("Data[username] = %v, want %q", event.Data["username"], "postgres")
	}
}

func TestTranslate_RedisConfigCommand(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(qhoneypotsEvent{
		Server: "redis_server",
		Action: "command",
		SrcIP:  "192.168.1.100",
		Data: map[string]any{
			"command": "CONFIG SET dir /var/spool/cron",
		},
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "command.exec" {
		t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
	}
	if event.Severity != "critical" {
		t.Errorf("Severity = %q, want %q", event.Severity, "critical")
	}
}

func TestTranslate_RedisEvalCommand(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(qhoneypotsEvent{
		Server: "redis_server",
		Action: "command",
		SrcIP:  "10.0.0.1",
		Data: map[string]any{
			"command": "EVAL script 0",
		},
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.Severity != "critical" {
		t.Errorf("Severity = %q, want %q", event.Severity, "critical")
	}
}

func TestTranslate_LDAPConnection(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(qhoneypotsEvent{
		Timestamp: "2026-01-15T10:30:00",
		Server:    "ldap_server",
		Action:    "connection",
		SrcIP:     "192.168.1.100",
		SrcPort:   45678,
		Data: map[string]any{
			"filter":  "(uid=admin)",
			"base_dn": "dc=example,dc=com",
		},
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "connection" {
		t.Errorf("EventType = %q, want %q", event.EventType, "connection")
	}
	if event.Severity != "medium" {
		t.Errorf("Severity = %q, want %q for LDAP search", event.Severity, "medium")
	}
}

func TestTranslate_GenericConnection(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(qhoneypotsEvent{
		Server: "dns_server",
		Action: "connection",
		SrcIP:  "10.0.0.1",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.Severity != "info" {
		t.Errorf("Severity = %q, want %q for generic connection", event.Severity, "info")
	}
}

func TestTranslate_GenericCommand(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(qhoneypotsEvent{
		Server: "oracle_server",
		Action: "command",
		SrcIP:  "10.0.0.1",
		Data: map[string]any{
			"command": "SELECT * FROM users",
		},
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "command.exec" {
		t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
	}
	if event.Severity != "medium" {
		t.Errorf("Severity = %q, want %q", event.Severity, "medium")
	}
}

func TestTranslate_EmptyServerAndAction(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(qhoneypotsEvent{
		SrcIP: "10.0.0.1",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event != nil {
		t.Fatalf("expected nil event, got %+v", event)
	}
}

func TestTranslate_MalformedJSON(t *testing.T) {
	a := newTestAdapter()
	_, err := a.translate([]byte("not json"))
	if err == nil {
		t.Error("expected error for malformed input")
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "qhoneypots" {
		t.Errorf("Name() = %q, want %q", a.Name(), "qhoneypots")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/qhoneypots.json"}, adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	err := a.HealthCheck(context.Background())
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/qhoneypots/qhoneypots.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/qhoneypots/qhoneypots.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	if a.common.SessionPrefix != "qhoneypots" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "qhoneypots")
	}
}

func TestTranslate_NATSSubject(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(qhoneypotsEvent{
		Server: "redis_server",
		Action: "command",
		SrcIP:  "10.0.0.1",
		Data:   map[string]any{"command": "GET key"},
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := "cicdecoy.decoy.events.test-qhoneypots-01.command.exec"
	if got := event.NATSSubject(); got != want {
		t.Errorf("NATSSubject() = %q, want %q", got, want)
	}
}

func TestStart_BackfillAndCheckpoint(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "qhoneypots.json")
	cpPath := filepath.Join(dir, "qhoneypots.ckpt")

	line1 := `{"timestamp":"2026-01-15T10:30:00","server":"ldap_server","action":"connection","src_ip":"192.168.1.100","src_port":45678,"data":{"filter":"(uid=admin)"}}` + "\n"
	line2 := `{"timestamp":"2026-01-15T10:30:05","server":"redis_server","action":"command","src_ip":"192.168.1.100","data":{"command":"CONFIG SET dir /var/spool/cron"}}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       true,
	}, adapter.Config{
		DecoyName:     "test-qhoneypots-01",
		DecoyTier:     2,
		SessionPrefix: "qhoneypots",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)

	done := make(chan struct{})
	go func() {
		_ = a.Start(ctx, events)
		close(done)
	}()

	var received []schema.Event
	timeout := time.After(2 * time.Second)
	for i := 0; i < 2; i++ {
		select {
		case e := <-events:
			received = append(received, e)
		case <-timeout:
			t.Fatalf("timed out waiting for events, got %d", len(received))
		}
	}
	cancel()
	<-done

	if len(received) != 2 {
		t.Fatalf("got %d events, want 2", len(received))
	}
	if received[0].EventType != "connection" {
		t.Errorf("event[0].EventType = %q, want %q", received[0].EventType, "connection")
	}
	if received[1].EventType != "command.exec" {
		t.Errorf("event[1].EventType = %q, want %q", received[1].EventType, "command.exec")
	}
	if received[1].Severity != "critical" {
		t.Errorf("event[1].Severity = %q, want %q", received[1].Severity, "critical")
	}

	offset, ok, err := checkpoint.Read(cpPath)
	if err != nil {
		t.Fatalf("read checkpoint: %v", err)
	}
	if !ok {
		t.Fatal("expected checkpoint to exist")
	}
	if offset <= 0 {
		t.Errorf("checkpoint offset = %d, want > 0", offset)
	}
}

func TestClassifyQHoneypotsCommand(t *testing.T) {
	tests := []struct {
		name     string
		server   string
		data     map[string]any
		expected string
	}{
		{"redis_config", "redis_server", map[string]any{"command": "CONFIG SET dir /tmp"}, "critical"},
		{"redis_eval", "redis_server", map[string]any{"command": "EVAL script 0"}, "critical"},
		{"redis_get", "redis_server", map[string]any{"command": "GET key"}, "medium"},
		{"oracle_query", "oracle_server", map[string]any{"command": "SELECT 1"}, "medium"},
		{"no_data", "redis_server", nil, "medium"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyQHoneypotsCommand(tt.server, tt.data)
			if got != tt.expected {
				t.Errorf("classifyQHoneypotsCommand(%q, %v) = %q, want %q", tt.server, tt.data, got, tt.expected)
			}
		})
	}
}

func TestClassifyQHoneypotsConnection(t *testing.T) {
	tests := []struct {
		name     string
		server   string
		data     map[string]any
		expected string
	}{
		{"ldap_with_filter", "ldap_server", map[string]any{"filter": "(uid=admin)"}, "medium"},
		{"ldap_no_filter", "ldap_server", map[string]any{}, "info"},
		{"dns_connection", "dns_server", nil, "info"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyQHoneypotsConnection(tt.server, tt.data)
			if got != tt.expected {
				t.Errorf("classifyQHoneypotsConnection(%q, %v) = %q, want %q", tt.server, tt.data, got, tt.expected)
			}
		})
	}
}
