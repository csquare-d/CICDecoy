package glutton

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

func newTestAdapter() *GluttonAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-glutton-01",
		DecoyTier:     2,
		SessionPrefix: "glutton",
	}, logger)
}

func TestTranslate_NewConnection(t *testing.T) {
	a := newTestAdapter()

	raw := `{"ts":"2026-01-15T10:30:00Z","handler":"ssh","src_ip":"192.168.1.100","src_port":45678,"msg":"new connection","session":"abc123"}`

	event, err := a.translate([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}
	if event.EventType != "connection" {
		t.Errorf("EventType = %q, want %q", event.EventType, "connection")
	}
	if event.Severity != "info" {
		t.Errorf("Severity = %q, want %q", event.Severity, "info")
	}
	if event.SourceIP != "192.168.1.100" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "192.168.1.100")
	}
	if event.SourcePort != 45678 {
		t.Errorf("SourcePort = %d, want %d", event.SourcePort, 45678)
	}
	if event.SessionID != "glutton-abc123" {
		t.Errorf("SessionID = %q, want %q", event.SessionID, "glutton-abc123")
	}
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        gluttonEvent
		wantType     string
		wantSeverity string
		wantNil      bool
	}{
		{
			name:         "new_connection",
			input:        gluttonEvent{Ts: "2026-01-15T10:30:00Z", Handler: "ssh", SrcIP: "10.0.0.1", SrcPort: 1234, Msg: "new connection", Session: "s1"},
			wantType:     "connection",
			wantSeverity: "info",
		},
		{
			name:         "login",
			input:        gluttonEvent{Ts: "2026-01-15T10:30:05Z", Handler: "ssh", SrcIP: "10.0.0.1", Msg: "login", Session: "s1", Username: "root", Password: "toor"},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
		},
		{
			name:         "command",
			input:        gluttonEvent{Ts: "2026-01-15T10:30:10Z", Handler: "ssh", SrcIP: "10.0.0.1", Msg: "command", Session: "s1", Cmd: "whoami"},
			wantType:     "command.exec",
			wantSeverity: "medium",
		},
		{
			name:         "unknown_msg",
			input:        gluttonEvent{Handler: "ssh", SrcIP: "10.0.0.1", Msg: "other", Session: "s1"},
			wantType:     "connection",
			wantSeverity: "info",
		},
		{
			name:    "empty_event_returns_nil",
			input:   gluttonEvent{},
			wantNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := json.Marshal(tt.input)
			if err != nil {
				t.Fatalf("marshal input: %v", err)
			}

			event, err := a.translate(raw)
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
			if event.Adapter.Name != "glutton" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "glutton")
			}
		})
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
	if a.Name() != "glutton" {
		t.Errorf("Name() = %q, want %q", a.Name(), "glutton")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/glutton/glutton.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/glutton/glutton.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)
	if a.common.SessionPrefix != "glutton" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "glutton")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/glutton.json"}, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)
	if err := a.HealthCheck(context.Background()); err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "glutton.json")

	line := `{"ts":"2026-01-15T10:30:00Z","handler":"ssh","src_ip":"192.168.1.100","src_port":45678,"msg":"new connection","session":"abc123"}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "glutton",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() { _ = a.Start(ctx, events) }()

	select {
	case e := <-events:
		if e.EventType != "connection" {
			t.Errorf("EventType = %q, want %q", e.EventType, "connection")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for event")
	}
}

func TestStart_CheckpointWriteAndResume(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "glutton.json")
	cpPath := filepath.Join(dir, "glutton.ckpt")

	line1 := `{"ts":"2026-01-15T10:30:00Z","handler":"ssh","src_ip":"192.168.1.100","src_port":45678,"msg":"new connection","session":"s1"}` + "\n"
	line2 := `{"ts":"2026-01-15T10:30:05Z","handler":"ssh","src_ip":"192.168.1.100","msg":"login","session":"s1","username":"root","password":"toor"}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, CheckpointPath: cpPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "glutton",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)

	done := make(chan struct{})
	go func() {
		_ = a.Start(ctx, events)
		close(done)
	}()

	for i := 0; i < 2; i++ {
		select {
		case <-events:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for event %d", i)
		}
	}
	cancel()
	<-done

	offset, ok, err := checkpoint.Read(cpPath)
	if err != nil {
		t.Fatalf("read checkpoint: %v", err)
	}
	if !ok || offset <= 0 {
		t.Fatal("expected valid checkpoint")
	}
}

func TestMetrics_Counting(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "glutton.json")

	line := `{"ts":"2026-01-15T10:30:00Z","handler":"ssh","src_ip":"192.168.1.100","src_port":45678,"msg":"new connection","session":"s1"}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "glutton",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() { _ = a.Start(ctx, events) }()

	select {
	case <-events:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out")
	}

	time.Sleep(200 * time.Millisecond)
	cancel()

	emitted, _, _, lastEvent := a.Metrics()
	if emitted != 1 {
		t.Errorf("eventsEmitted = %d, want 1", emitted)
	}
	if lastEvent.IsZero() {
		t.Error("lastEventTime should be set")
	}
}
