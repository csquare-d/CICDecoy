package nosqlpot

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

func newTestAdapter() *NoSQLPotAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-mongo-01",
		DecoyTier:     2,
		SessionPrefix: "nosqlpot",
	}, logger)
}

func TestTranslate_AuthCommands(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        nosqlpotEvent
		wantType     string
		wantSeverity string
	}{
		{
			name: "authenticate",
			input: nosqlpotEvent{
				Command:  "authenticate",
				Database: "admin",
				SrcIP:    "10.0.0.1",
			},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
		},
		{
			name: "createUser",
			input: nosqlpotEvent{
				Command:  "createUser",
				Database: "admin",
				SrcIP:    "10.0.0.1",
			},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(tt.input)
			event, err := a.translate(raw)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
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
		})
	}
}

func TestTranslate_FindSystemCollection(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(nosqlpotEvent{
		Timestamp:  "2026-01-15T10:30:00Z",
		SrcIP:      "192.168.1.100",
		SrcPort:    45678,
		Command:    "find",
		Database:   "admin",
		Collection: "system.users",
		Query:      map[string]any{},
	})

	event, err := a.translate(raw)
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
	if event.Data["collection"] != "system.users" {
		t.Errorf("Data[collection] = %v, want %q", event.Data["collection"], "system.users")
	}
}

func TestTranslate_FindNonSystemCollection(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(nosqlpotEvent{
		Command:    "find",
		Database:   "mydb",
		Collection: "users",
		SrcIP:      "10.0.0.1",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.Severity != "info" {
		t.Errorf("Severity = %q, want %q for non-system collection", event.Severity, "info")
	}
}

func TestTranslate_DataManipulation(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name    string
		command string
	}{
		{"insert", "insert"},
		{"update", "update"},
		{"delete", "delete"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(nosqlpotEvent{
				Command:    tt.command,
				Database:   "test",
				Collection: "ransomware_note",
				SrcIP:      "10.0.0.1",
				Data:       map[string]any{"readme": "pay bitcoin"},
			})
			event, err := a.translate(raw)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if event.EventType != "command.exec" {
				t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
			}
			if event.Severity != "high" {
				t.Errorf("Severity = %q, want %q", event.Severity, "high")
			}
		})
	}
}

func TestTranslate_DropDatabase(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(nosqlpotEvent{
		Command:  "dropDatabase",
		Database: "production",
		SrcIP:    "10.0.0.1",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.Severity != "critical" {
		t.Errorf("Severity = %q, want %q", event.Severity, "critical")
	}
}

func TestTranslate_EmptyCommand(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(nosqlpotEvent{
		SrcIP: "10.0.0.1",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event != nil {
		t.Fatalf("expected nil event for empty command, got %+v", event)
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
	if a.Name() != "nosqlpot" {
		t.Errorf("Name() = %q, want %q", a.Name(), "nosqlpot")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/nosqlpot.json"}, adapter.Config{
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
	if cfg.LogPath != "/var/log/nosqlpot/nosqlpot.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/nosqlpot/nosqlpot.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	if a.common.SessionPrefix != "nosqlpot" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "nosqlpot")
	}
}

func TestTranslate_NATSSubject(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(nosqlpotEvent{
		Command:    "find",
		Database:   "admin",
		Collection: "system.users",
		SrcIP:      "10.0.0.1",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := "cicdecoy.decoy.events.test-mongo-01.command.exec"
	if got := event.NATSSubject(); got != want {
		t.Errorf("NATSSubject() = %q, want %q", got, want)
	}
}

func TestStart_BackfillAndCheckpoint(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "nosqlpot.json")
	cpPath := filepath.Join(dir, "nosqlpot.ckpt")

	line1 := `{"timestamp":"2026-01-15T10:30:00Z","src_ip":"192.168.1.100","src_port":45678,"command":"find","database":"admin","collection":"system.users","query":{}}` + "\n"
	line2 := `{"timestamp":"2026-01-15T10:30:05Z","src_ip":"192.168.1.100","command":"insert","database":"test","collection":"ransomware_note","data":{"readme":"pay bitcoin"}}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       true,
	}, adapter.Config{
		DecoyName:     "test-mongo-01",
		DecoyTier:     2,
		SessionPrefix: "nosqlpot",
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
	if received[0].Severity != "medium" {
		t.Errorf("event[0].Severity = %q, want %q", received[0].Severity, "medium")
	}
	if received[1].Severity != "high" {
		t.Errorf("event[1].Severity = %q, want %q", received[1].Severity, "high")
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

func TestMetrics_Counting(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "nosqlpot.json")

	known := `{"src_ip":"10.0.0.1","command":"find","database":"admin","collection":"system.users"}` + "\n"
	empty := `{"src_ip":"10.0.0.1"}` + "\n"
	os.WriteFile(logPath, []byte(known+empty), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "nosqlpot",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	select {
	case <-events:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out")
	}

	time.Sleep(200 * time.Millisecond)
	cancel()

	emitted, skipped, errors, lastEvent := a.Metrics()
	if emitted != 1 {
		t.Errorf("eventsEmitted = %d, want 1", emitted)
	}
	if skipped != 1 {
		t.Errorf("eventsSkipped = %d, want 1", skipped)
	}
	if errors != 0 {
		t.Errorf("errors = %d, want 0", errors)
	}
	if lastEvent.IsZero() {
		t.Error("lastEventTime should be set")
	}
}

func TestIsSystemCollection(t *testing.T) {
	if !isSystemCollection("system.users") {
		t.Error("system.users should be a system collection")
	}
	if !isSystemCollection("system.profile") {
		t.Error("system.profile should be a system collection")
	}
	if isSystemCollection("users") {
		t.Error("users should not be a system collection")
	}
}
