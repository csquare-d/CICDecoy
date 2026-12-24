package miniprint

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

func newTestAdapter() *MiniprintAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-printer-01",
		DecoyTier:     1,
		SessionPrefix: "miniprint",
	}, logger)
}

func TestTranslate_GetPrinterAttributes(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","src_port":45678,"operation":"Get-Printer-Attributes","uri":"ipp://10.0.0.5/printers/default"}`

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
	if event.Data["recon"] != true {
		t.Errorf("Data[recon] = %v, want true", event.Data["recon"])
	}
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        miniprintEvent
		wantType     string
		wantSeverity string
		wantNil      bool
		checkData    map[string]any
	}{
		{
			name:         "get_printer_attributes",
			input:        miniprintEvent{SrcIP: "10.0.0.1", SrcPort: 1234, Operation: "Get-Printer-Attributes", URI: "ipp://10.0.0.5/printers/default"},
			wantType:     "connection",
			wantSeverity: "info",
			checkData:    map[string]any{"recon": true},
		},
		{
			name:         "get_jobs",
			input:        miniprintEvent{SrcIP: "10.0.0.1", SrcPort: 1234, Operation: "Get-Jobs", URI: "ipp://10.0.0.5/printers/default"},
			wantType:     "connection",
			wantSeverity: "info",
			checkData:    map[string]any{"recon": true},
		},
		{
			name:         "print_job",
			input:        miniprintEvent{SrcIP: "10.0.0.1", SrcPort: 1234, Operation: "Print-Job", URI: "ipp://10.0.0.5/printers/default", DocumentName: "malicious.ps"},
			wantType:     "file.access",
			wantSeverity: "high",
			checkData:    map[string]any{"document_name": "malicious.ps", "access_type": "upload"},
		},
		{
			name:         "other_operation",
			input:        miniprintEvent{SrcIP: "10.0.0.1", SrcPort: 1234, Operation: "Cancel-Job", URI: "ipp://10.0.0.5/printers/default"},
			wantType:     "command.exec",
			wantSeverity: "info",
		},
		{
			name:    "empty_event_returns_nil",
			input:   miniprintEvent{},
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
			if event.Adapter.Name != "miniprint" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "miniprint")
			}

			for k, want := range tt.checkData {
				got, ok := event.Data[k]
				if !ok {
					t.Errorf("Data[%q] missing", k)
					continue
				}
				if got != want {
					t.Errorf("Data[%q] = %v, want %v", k, got, want)
				}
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
	if a.Name() != "miniprint" {
		t.Errorf("Name() = %q, want %q", a.Name(), "miniprint")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/miniprint/miniprint.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/miniprint/miniprint.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)
	if a.common.SessionPrefix != "miniprint" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "miniprint")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/miniprint.json"}, adapter.Config{DecoyName: "test", DecoyTier: 1}, logger)
	if err := a.HealthCheck(context.Background()); err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "miniprint.json")

	line := `{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","src_port":45678,"operation":"Get-Printer-Attributes","uri":"ipp://10.0.0.5/printers/default"}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "miniprint",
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
	logPath := filepath.Join(dir, "miniprint.json")
	cpPath := filepath.Join(dir, "miniprint.ckpt")

	line1 := `{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","src_port":45678,"operation":"Get-Printer-Attributes","uri":"ipp://10.0.0.5/printers/default"}` + "\n"
	line2 := `{"timestamp":"2026-01-15T10:30:05","src_ip":"192.168.1.100","src_port":45679,"operation":"Print-Job","uri":"ipp://10.0.0.5/printers/default","document_name":"test.ps"}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, CheckpointPath: cpPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "miniprint",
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
	logPath := filepath.Join(dir, "miniprint.json")

	line := `{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","src_port":45678,"operation":"Get-Printer-Attributes","uri":"ipp://10.0.0.5/printers/default"}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath, Backfill: true}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "miniprint",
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
