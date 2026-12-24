package honeydb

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

func newTestAdapter() *HoneyDBAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-honeydb-01",
		DecoyTier:     2,
		SessionPrefix: "honeydb",
	}, logger)
}

func TestTranslate_ConnectEvent(t *testing.T) {
	a := newTestAdapter()

	raw := `{"date":"2026-01-15","time":"10:30:00","millisecond":"123","session":"abc123","protocol":"tcp","event":"CONNECT","local_host":"10.0.0.5","local_port":8080,"remote_host":"192.168.1.100","remote_port":45678,"data":"","bytes":0,"data_hash":""}`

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
	if event.SessionID != "honeydb-abc123" {
		t.Errorf("SessionID = %q, want %q", event.SessionID, "honeydb-abc123")
	}
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        honeydbEvent
		wantType     string
		wantSeverity string
		wantNil      bool
	}{
		{
			name:         "connect",
			input:        honeydbEvent{Session: "s1", Protocol: "tcp", Event: "CONNECT", RemoteHost: "10.0.0.1", RemotePort: 1234, LocalHost: "10.0.0.5", LocalPort: 80},
			wantType:     "connection",
			wantSeverity: "info",
		},
		{
			name:         "data_event",
			input:        honeydbEvent{Session: "s1", Protocol: "tcp", Event: "DATA", RemoteHost: "10.0.0.1", RemotePort: 1234, Data: "GET / HTTP/1.1", Bytes: 15, DataHash: "abc"},
			wantType:     "command.exec",
			wantSeverity: "medium",
		},
		{
			name:         "close_event",
			input:        honeydbEvent{Session: "s1", Protocol: "tcp", Event: "CLOSE", RemoteHost: "10.0.0.1", RemotePort: 1234},
			wantType:     "session.closed",
			wantSeverity: "info",
		},
		{
			name:         "disconnect_event",
			input:        honeydbEvent{Session: "s1", Protocol: "tcp", Event: "DISCONNECT", RemoteHost: "10.0.0.1", RemotePort: 1234},
			wantType:     "session.closed",
			wantSeverity: "info",
		},
		{
			name:         "unknown_no_data",
			input:        honeydbEvent{Session: "s1", Protocol: "tcp", Event: "OTHER", RemoteHost: "10.0.0.1"},
			wantType:     "connection",
			wantSeverity: "info",
		},
		{
			name:    "empty_event_returns_nil",
			input:   honeydbEvent{},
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
			if event.Adapter.Name != "honeydb" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "honeydb")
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
	if a.Name() != "honeydb" {
		t.Errorf("Name() = %q, want %q", a.Name(), "honeydb")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/honeydb/honeydb.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/honeydb/honeydb.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)
	if a.common.SessionPrefix != "honeydb" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "honeydb")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/honeydb.json"}, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)
	if err := a.HealthCheck(context.Background()); err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "honeydb.json")

	line := `{"date":"2026-01-15","time":"10:30:00","millisecond":"123","session":"abc123","protocol":"tcp","event":"CONNECT","local_host":"10.0.0.5","local_port":8080,"remote_host":"192.168.1.100","remote_port":45678,"data":"","bytes":0,"data_hash":""}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "honeydb",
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
	logPath := filepath.Join(dir, "honeydb.json")
	cpPath := filepath.Join(dir, "honeydb.ckpt")

	line1 := `{"date":"2026-01-15","time":"10:30:00","millisecond":"123","session":"s1","protocol":"tcp","event":"CONNECT","local_host":"10.0.0.5","local_port":8080,"remote_host":"192.168.1.100","remote_port":45678,"data":"","bytes":0,"data_hash":""}` + "\n"
	line2 := `{"date":"2026-01-15","time":"10:30:05","millisecond":"456","session":"s1","protocol":"tcp","event":"DATA","local_host":"10.0.0.5","local_port":8080,"remote_host":"192.168.1.100","remote_port":45678,"data":"GET /","bytes":5,"data_hash":"abc"}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, CheckpointPath: cpPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "honeydb",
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
