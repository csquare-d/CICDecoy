package pyrdp

import (
	"context"
	"encoding/json"
	"fmt"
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

func newTestAdapter() *PyRDPAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-rdp-01",
		DecoyTier:     3,
		SessionPrefix: "pyrdp",
	}, logger)
}

func TestTranslate_Connection(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00Z","type":"connection","src_ip":"192.168.1.100","src_port":45678,"session_id":"abc123","client_name":"WORKSTATION1","client_build":19041,"keyboard_layout":"en-US"}`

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
	if event.SessionID != "pyrdp-abc123" {
		t.Errorf("SessionID = %q, want %q", event.SessionID, "pyrdp-abc123")
	}
	if event.Source.Decoy != "test-rdp-01" {
		t.Errorf("Source.Decoy = %q, want %q", event.Source.Decoy, "test-rdp-01")
	}
	if event.Data["protocol"] != "rdp" {
		t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], "rdp")
	}
	if event.Data["client_name"] != "WORKSTATION1" {
		t.Errorf("Data[client_name] = %v, want %q", event.Data["client_name"], "WORKSTATION1")
	}
	if event.Data["keyboard_layout"] != "en-US" {
		t.Errorf("Data[keyboard_layout] = %v, want %q", event.Data["keyboard_layout"], "en-US")
	}
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        pyrdpEvent
		wantType     string
		wantSeverity string
		wantNil      bool
		checkData    map[string]any
	}{
		{
			name: "credentials",
			input: pyrdpEvent{
				Type:      "credentials",
				SessionID: "s1",
				SrcIP:     "10.0.0.1",
				Username:  "administrator",
				Password:  "P@ssw0rd",
				Domain:    "CORP",
			},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
			checkData: map[string]any{
				"username": "administrator",
				"password": "P@ssw0rd",
				"domain":   "CORP",
				"method":   "rdp",
				"accepted": true,
			},
		},
		{
			name: "clipboard",
			input: pyrdpEvent{
				Type:          "clipboard",
				SessionID:     "s2",
				SrcIP:         "10.0.0.1",
				Direction:     "client_to_server",
				ClipboardData: "sensitive data",
			},
			wantType:     "command.exec",
			wantSeverity: "high",
			checkData: map[string]any{
				"clipboard":  true,
				"direction":  "client_to_server",
				"data":       "sensitive data",
				"exfil_risk": true,
			},
		},
		{
			name: "clipboard_server_to_client",
			input: pyrdpEvent{
				Type:          "clipboard",
				SessionID:     "s3",
				Direction:     "server_to_client",
				ClipboardData: "some data",
			},
			wantType:     "command.exec",
			wantSeverity: "high",
			checkData: map[string]any{
				"exfil_risk": false,
			},
		},
		{
			name: "file_transfer",
			input: pyrdpEvent{
				Type:      "file_transfer",
				SessionID: "s4",
				SrcIP:     "10.0.0.1",
				Direction: "client_to_server",
				Filename:  "malware.exe",
				Size:      1048576,
				SHA256:    "abc123def456",
			},
			wantType:     "file.access",
			wantSeverity: "high",
			checkData: map[string]any{
				"access_type": "transfer",
				"direction":   "client_to_server",
				"filename":    "malware.exe",
				"sha256":      "abc123def456",
			},
		},
		{
			name: "keyboard_input",
			input: pyrdpEvent{
				Type:        "input",
				SessionID:   "s5",
				SrcIP:       "10.0.0.1",
				KeySequence: "dir C:\\Users\\admin\\Documents",
			},
			wantType:     "command.exec",
			wantSeverity: "medium",
			checkData: map[string]any{
				"key_sequence": "dir C:\\Users\\admin\\Documents",
				"input_type":   "keyboard",
			},
		},
		{
			name: "disconnect",
			input: pyrdpEvent{
				Type:            "disconnect",
				SessionID:       "s6",
				DurationSeconds: 25,
			},
			wantType:     "session.closed",
			wantSeverity: "info",
			checkData: map[string]any{
				"duration_seconds": 25,
			},
		},
		{
			name: "unknown_event",
			input: pyrdpEvent{
				Type:      "unknown_event_type",
				SessionID: "s7",
			},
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
			if event.Adapter.Name != "pyrdp" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "pyrdp")
			}
			if event.Version != "1.0" {
				t.Errorf("Version = %q, want %q", event.Version, "1.0")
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

func TestTranslate_MalformedJSON(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name  string
		input string
	}{
		{"empty_string", ""},
		{"not_json", "this is not json"},
		{"partial_json", `{"type": "connection"`},
		{"array_instead_of_object", `[1, 2, 3]`},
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

func TestTranslate_MissingFields(t *testing.T) {
	a := newTestAdapter()

	raw := `{"type":"connection"}`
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
	if event.SourceIP != "" {
		t.Errorf("SourceIP = %q, want empty", event.SourceIP)
	}
}

func TestTranslate_NATSSubject(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name        string
		eventType   string
		wantSubject string
	}{
		{"connection", "connection", "cicdecoy.decoy.events.test-rdp-01.connection"},
		{"auth_attempt", "credentials", "cicdecoy.decoy.events.test-rdp-01.auth.attempt"},
		{"command_exec", "input", "cicdecoy.decoy.events.test-rdp-01.command.exec"},
		{"file_access", "file_transfer", "cicdecoy.decoy.events.test-rdp-01.file.access"},
		{"session_closed", "disconnect", "cicdecoy.decoy.events.test-rdp-01.session.closed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(pyrdpEvent{
				Type:      tt.eventType,
				SessionID: "s1",
			})
			event, err := a.translate(raw)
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

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)

	if a.common.SessionPrefix != "pyrdp" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "pyrdp")
	}
}

func TestNew_CustomSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "custom",
	}, logger)

	if a.common.SessionPrefix != "custom" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "custom")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/pyrdp/pyrdp.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/pyrdp/pyrdp.json")
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "pyrdp" {
		t.Errorf("Name() = %q, want %q", a.Name(), "pyrdp")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/path/pyrdp.json"}, adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)

	err := a.HealthCheck(context.Background())
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestTruncate(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		n        int
		expected string
	}{
		{"short_string", "hello", 10, "hello"},
		{"exact_length", "hello", 5, "hello"},
		{"truncated", "hello world", 5, "hello..."},
		{"empty", "", 5, ""},
		{"zero_n", "hello", 0, "..."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := truncate(tt.input, tt.n)
			if got != tt.expected {
				t.Errorf("truncate(%q, %d) = %q, want %q", tt.input, tt.n, got, tt.expected)
			}
		})
	}
}

func TestStart_CheckpointWriteAndResume(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "pyrdp.json")
	cpPath := filepath.Join(dir, "pyrdp.ckpt")

	line1 := `{"type":"connection","session_id":"s1","src_ip":"10.0.0.1","src_port":1234,"client_name":"WS1","client_build":19041,"keyboard_layout":"en-US"}` + "\n"
	line2 := `{"type":"credentials","session_id":"s1","src_ip":"10.0.0.1","username":"admin","password":"pass","domain":"CORP"}` + "\n"
	if err := os.WriteFile(logPath, []byte(line1+line2), 0644); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "pyrdp",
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
	if received[1].EventType != "auth.attempt" {
		t.Errorf("event[1].EventType = %q, want %q", received[1].EventType, "auth.attempt")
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

	line3 := `{"type":"disconnect","session_id":"s1","duration_seconds":25}` + "\n"
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(line3)
	f.Close()

	a2 := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       false,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "pyrdp",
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
		if e.EventType != "session.closed" {
			t.Errorf("resumed event type = %q, want %q", e.EventType, "session.closed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resumed event")
	}
	cancel2()
	<-done2
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "pyrdp.json")

	line := `{"type":"connection","session_id":"s1","src_ip":"10.0.0.1","src_port":1234}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "pyrdp",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	select {
	case e := <-events:
		if e.EventType != "connection" {
			t.Errorf("EventType = %q, want %q", e.EventType, "connection")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out: backfill mode did not read existing events")
	}
	cancel()
}

func TestMetrics_Counting(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "pyrdp.json")

	known := `{"type":"connection","session_id":"s1","src_ip":"10.0.0.1","src_port":1234}` + "\n"
	unknown := `{"type":"unknown_internal","session_id":"s1"}` + "\n"
	os.WriteFile(logPath, []byte(known+unknown), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "pyrdp",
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

func TestStart_LargeJSONLine(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "pyrdp.json")

	longSeq := ""
	for i := 0; i < 100000; i++ {
		longSeq += "A"
	}
	line := fmt.Sprintf(`{"type":"input","session_id":"s1","src_ip":"10.0.0.1","key_sequence":"%s"}`, longSeq) + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "pyrdp",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	select {
	case e := <-events:
		if e.EventType != "command.exec" {
			t.Errorf("EventType = %q, want %q", e.EventType, "command.exec")
		}
		seq, ok := e.Data["key_sequence"].(string)
		if !ok || len(seq) != 100000 {
			t.Errorf("key_sequence length = %d, want 100000", len(seq))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out: 1MB buffer should handle large lines")
	}
	cancel()
}
