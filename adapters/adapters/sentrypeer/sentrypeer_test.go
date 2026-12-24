package sentrypeer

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

func newTestAdapter() *SentryPeerAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-voip-01",
		DecoyTier:     2,
		SessionPrefix: "sentrypeer",
	}, logger)
}

func TestTranslate_InviteEvent(t *testing.T) {
	a := newTestAdapter()

	raw := `{"app_name":"sentrypeer","app_version":"3.0.0","event_timestamp":"2026-01-15 10:30:00","event_uuid":"abc-123","created_by_node_id":"node1","collected_method":"responsive","transport_type":"UDP","source_ip":"192.168.1.100","called_number":"0044123456789","sip_message":"INVITE sip:123@10.0.0.5","sip_method":"INVITE","sip_user_agent":"friendly-scanner"}`

	event, err := a.translate([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}
	if event.EventType != "command.exec" {
		t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
	}
	if event.Severity != "high" {
		t.Errorf("Severity = %q, want %q", event.Severity, "high")
	}
	if event.SourceIP != "192.168.1.100" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "192.168.1.100")
	}
	if event.Data["toll_fraud"] != true {
		t.Errorf("Data[toll_fraud] = %v, want true", event.Data["toll_fraud"])
	}
	if event.Data["called_number"] != "0044123456789" {
		t.Errorf("Data[called_number] = %v, want %q", event.Data["called_number"], "0044123456789")
	}
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        sentrypeerEvent
		wantType     string
		wantSeverity string
		wantNil      bool
	}{
		{
			name: "invite_toll_fraud",
			input: sentrypeerEvent{
				EventUUID:    "uuid-1",
				SourceIP:     "10.0.0.1",
				SIPMethod:    "INVITE",
				CalledNumber: "0044123456789",
				SIPUserAgent: "friendly-scanner",
				TransportType: "UDP",
			},
			wantType:     "command.exec",
			wantSeverity: "high",
		},
		{
			name: "register_auth",
			input: sentrypeerEvent{
				EventUUID:    "uuid-2",
				SourceIP:     "10.0.0.2",
				SIPMethod:    "REGISTER",
				SIPUserAgent: "Asterisk",
				TransportType: "TCP",
			},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
		},
		{
			name: "options_probe",
			input: sentrypeerEvent{
				EventUUID:    "uuid-3",
				SourceIP:     "10.0.0.3",
				SIPMethod:    "OPTIONS",
				SIPUserAgent: "scanner",
				TransportType: "UDP",
			},
			wantType:     "connection",
			wantSeverity: "info",
		},
		{
			name: "unknown_method",
			input: sentrypeerEvent{
				EventUUID: "uuid-4",
				SourceIP:  "10.0.0.4",
				SIPMethod: "BYE",
			},
			wantType:     "command.exec",
			wantSeverity: "info",
		},
		{
			name:    "empty_event_returns_nil",
			input:   sentrypeerEvent{},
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
			if event.Adapter.Name != "sentrypeer" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "sentrypeer")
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
	if a.Name() != "sentrypeer" {
		t.Errorf("Name() = %q, want %q", a.Name(), "sentrypeer")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/sentrypeer/sentrypeer.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/sentrypeer/sentrypeer.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)
	if a.common.SessionPrefix != "sentrypeer" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "sentrypeer")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/sentrypeer.json"}, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)
	if err := a.HealthCheck(context.Background()); err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sentrypeer.json")

	line := `{"app_name":"sentrypeer","event_timestamp":"2026-01-15 10:30:00","event_uuid":"abc-123","source_ip":"192.168.1.100","sip_method":"INVITE","called_number":"123","sip_user_agent":"scanner","transport_type":"UDP"}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "sentrypeer",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() { _ = a.Start(ctx, events) }()

	select {
	case e := <-events:
		if e.EventType != "command.exec" {
			t.Errorf("EventType = %q, want %q", e.EventType, "command.exec")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for event")
	}
}

func TestStart_CheckpointWriteAndResume(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sentrypeer.json")
	cpPath := filepath.Join(dir, "sentrypeer.ckpt")

	line1 := `{"event_timestamp":"2026-01-15 10:30:00","event_uuid":"uuid-1","source_ip":"192.168.1.100","sip_method":"INVITE","called_number":"123","sip_user_agent":"scanner","transport_type":"UDP"}` + "\n"
	line2 := `{"event_timestamp":"2026-01-15 10:30:05","event_uuid":"uuid-2","source_ip":"192.168.1.101","sip_method":"REGISTER","sip_user_agent":"asterisk","transport_type":"TCP"}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, CheckpointPath: cpPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "sentrypeer",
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
