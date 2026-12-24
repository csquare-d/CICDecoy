package wordpot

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

func newTestAdapter() *WordpotAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-wordpress-01",
		DecoyTier:     2,
		SessionPrefix: "wordpot",
	}, logger)
}

func TestTranslate_LoginAttempt(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","method":"POST","path":"/wp-login.php","user_agent":"WPScan v3.8","post_data":{"log":"admin","pwd":"password123"},"status":200}`

	event, err := a.translate([]byte(raw))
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
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        wordpotEvent
		wantType     string
		wantSeverity string
		wantNil      bool
	}{
		{
			name:         "wp_login_post",
			input:        wordpotEvent{SrcIP: "10.0.0.1", Method: "POST", Path: "/wp-login.php", UserAgent: "WPScan", PostData: map[string]any{"log": "admin", "pwd": "pass"}},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
		},
		{
			name:         "xmlrpc_brute_force",
			input:        wordpotEvent{SrcIP: "10.0.0.1", Method: "POST", Path: "/xmlrpc.php", UserAgent: "curl/7.68"},
			wantType:     "command.exec",
			wantSeverity: "high",
		},
		{
			name:         "plugin_scan",
			input:        wordpotEvent{SrcIP: "10.0.0.1", Method: "GET", Path: "/wp-content/plugins/revslider/", UserAgent: "Mozilla/5.0"},
			wantType:     "command.exec",
			wantSeverity: "medium",
		},
		{
			name:         "theme_scan",
			input:        wordpotEvent{SrcIP: "10.0.0.1", Method: "GET", Path: "/wp-content/themes/twentytwenty/", UserAgent: "Mozilla/5.0"},
			wantType:     "command.exec",
			wantSeverity: "medium",
		},
		{
			name:         "wp_includes_scan",
			input:        wordpotEvent{SrcIP: "10.0.0.1", Method: "GET", Path: "/wp-includes/wlwmanifest.xml", UserAgent: "Mozilla/5.0"},
			wantType:     "command.exec",
			wantSeverity: "medium",
		},
		{
			name:         "generic_request",
			input:        wordpotEvent{SrcIP: "10.0.0.1", Method: "GET", Path: "/", UserAgent: "Mozilla/5.0"},
			wantType:     "command.exec",
			wantSeverity: "info",
		},
		{
			name:         "wp_login_get",
			input:        wordpotEvent{SrcIP: "10.0.0.1", Method: "GET", Path: "/wp-login.php", UserAgent: "Mozilla/5.0"},
			wantType:     "command.exec",
			wantSeverity: "info",
		},
		{
			name:    "empty_event_returns_nil",
			input:   wordpotEvent{},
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
			if event.Adapter.Name != "wordpot" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "wordpot")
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
	if a.Name() != "wordpot" {
		t.Errorf("Name() = %q, want %q", a.Name(), "wordpot")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/wordpot/wordpot.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/wordpot/wordpot.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)
	if a.common.SessionPrefix != "wordpot" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "wordpot")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/wordpot.json"}, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)
	if err := a.HealthCheck(context.Background()); err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "wordpot.json")

	line := `{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","method":"POST","path":"/wp-login.php","user_agent":"WPScan","post_data":{"log":"admin","pwd":"pass"},"status":200}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "wordpot",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() { _ = a.Start(ctx, events) }()

	select {
	case e := <-events:
		if e.EventType != "auth.attempt" {
			t.Errorf("EventType = %q, want %q", e.EventType, "auth.attempt")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for event")
	}
}

func TestStart_CheckpointWriteAndResume(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "wordpot.json")
	cpPath := filepath.Join(dir, "wordpot.ckpt")

	line1 := `{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","method":"POST","path":"/wp-login.php","user_agent":"WPScan","post_data":{"log":"admin","pwd":"pass"},"status":200}` + "\n"
	line2 := `{"timestamp":"2026-01-15T10:30:05","src_ip":"192.168.1.100","method":"POST","path":"/xmlrpc.php","user_agent":"curl/7.68","status":200}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, CheckpointPath: cpPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "wordpot",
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
