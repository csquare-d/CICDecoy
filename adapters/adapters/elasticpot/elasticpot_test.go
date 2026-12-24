package elasticpot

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

func newTestAdapter() *ElasticpotAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-elastic-01",
		DecoyTier:     2,
		SessionPrefix: "elasticpot",
	}, logger)
}

func TestTranslate_SearchRequest(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","src_port":45678,"method":"GET","path":"/_search","query":"{\"query\":{\"match_all\":{}}}","user_agent":"python-requests/2.28.0"}`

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
	if event.Severity != "medium" {
		t.Errorf("Severity = %q, want %q", event.Severity, "medium")
	}
	if event.SourceIP != "192.168.1.100" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "192.168.1.100")
	}
	if event.SourcePort != 45678 {
		t.Errorf("SourcePort = %d, want %d", event.SourcePort, 45678)
	}
	if event.Data["method"] != "GET" {
		t.Errorf("Data[method] = %v, want %q", event.Data["method"], "GET")
	}
	if event.Data["path"] != "/_search" {
		t.Errorf("Data[path] = %v, want %q", event.Data["path"], "/_search")
	}
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        elasticpotEvent
		wantType     string
		wantSeverity string
		wantNil      bool
	}{
		{
			name:         "search_recon",
			input:        elasticpotEvent{SrcIP: "10.0.0.1", SrcPort: 1234, Method: "GET", Path: "/_search", UserAgent: "curl/7.68"},
			wantType:     "command.exec",
			wantSeverity: "medium",
		},
		{
			name:         "cat_indices_recon",
			input:        elasticpotEvent{SrcIP: "10.0.0.1", SrcPort: 1234, Method: "GET", Path: "/_cat/indices"},
			wantType:     "command.exec",
			wantSeverity: "medium",
		},
		{
			name:         "put_destructive",
			input:        elasticpotEvent{SrcIP: "10.0.0.1", SrcPort: 1234, Method: "PUT", Path: "/test-index"},
			wantType:     "command.exec",
			wantSeverity: "high",
		},
		{
			name:         "delete_destructive",
			input:        elasticpotEvent{SrcIP: "10.0.0.1", SrcPort: 1234, Method: "DELETE", Path: "/test-index"},
			wantType:     "command.exec",
			wantSeverity: "high",
		},
		{
			name:         "bulk_destructive",
			input:        elasticpotEvent{SrcIP: "10.0.0.1", SrcPort: 1234, Method: "POST", Path: "/_bulk"},
			wantType:     "command.exec",
			wantSeverity: "high",
		},
		{
			name:         "generic_get",
			input:        elasticpotEvent{SrcIP: "10.0.0.1", SrcPort: 1234, Method: "GET", Path: "/"},
			wantType:     "command.exec",
			wantSeverity: "info",
		},
		{
			name:    "empty_event_returns_nil",
			input:   elasticpotEvent{},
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
			if event.Adapter.Name != "elasticpot" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "elasticpot")
			}
			if event.Version != "1.0" {
				t.Errorf("Version = %q, want %q", event.Version, "1.0")
			}
		})
	}
}

func TestTranslate_MalformedJSON(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name  string
		input string
	}{
		{"empty_string", ""},
		{"not_json", "this is not json"},
		{"partial_json", `{"src_ip": "10.0.0.1"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := a.translate([]byte(tt.input))
			if err == nil {
				t.Error("expected error for malformed input")
			}
		})
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "elasticpot" {
		t.Errorf("Name() = %q, want %q", a.Name(), "elasticpot")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/elasticpot/elasticpot.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/elasticpot/elasticpot.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	if a.common.SessionPrefix != "elasticpot" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "elasticpot")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/path/elasticpot.json"}, adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	err := a.HealthCheck(context.Background())
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "elasticpot.json")

	line := `{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","src_port":45678,"method":"GET","path":"/_search","query":"{}","user_agent":"curl/7.68"}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "elasticpot",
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
	logPath := filepath.Join(dir, "elasticpot.json")
	cpPath := filepath.Join(dir, "elasticpot.ckpt")

	line1 := `{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","src_port":45678,"method":"GET","path":"/_search","query":"{}","user_agent":"curl/7.68"}` + "\n"
	line2 := `{"timestamp":"2026-01-15T10:30:05","src_ip":"192.168.1.100","src_port":45679,"method":"DELETE","path":"/test-index","query":"","user_agent":"curl/7.68"}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, CheckpointPath: cpPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "elasticpot",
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

	line3 := `{"timestamp":"2026-01-15T10:30:10","src_ip":"192.168.1.101","src_port":45680,"method":"GET","path":"/_cat/indices","query":"","user_agent":"curl/7.68"}` + "\n"
	f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0644)
	f.WriteString(line3)
	f.Close()

	a2 := New(Config{LogPath: logPath, CheckpointPath: cpPath, Backfill: false}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "elasticpot",
	}, logger)

	events2 := make(chan schema.Event, 10)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)

	done2 := make(chan struct{})
	go func() {
		_ = a2.Start(ctx2, events2)
		close(done2)
	}()

	select {
	case e := <-events2:
		if e.Severity != "medium" {
			t.Errorf("resumed event severity = %q, want %q", e.Severity, "medium")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resumed event")
	}
	cancel2()
	<-done2
}

func TestMetrics_Counting(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "elasticpot.json")

	line := `{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","src_port":45678,"method":"GET","path":"/_search","query":"{}","user_agent":"curl/7.68"}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "elasticpot",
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

func TestClassifySeverity(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		path     string
		expected string
	}{
		{"put_high", "PUT", "/test-index", "high"},
		{"delete_high", "DELETE", "/test-index", "high"},
		{"bulk_high", "POST", "/_bulk", "high"},
		{"search_medium", "GET", "/_search", "medium"},
		{"cat_medium", "GET", "/_cat/indices", "medium"},
		{"cluster_medium", "GET", "/_cluster/health", "medium"},
		{"generic_info", "GET", "/", "info"},
		{"post_generic_info", "POST", "/test", "info"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifySeverity(tt.method, tt.path)
			if got != tt.expected {
				t.Errorf("classifySeverity(%q, %q) = %q, want %q", tt.method, tt.path, got, tt.expected)
			}
		})
	}
}
