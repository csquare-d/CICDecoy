package rdpy

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/schema"
)

func newTestAdapter() *RDPYAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-rdp-01",
		DecoyTier:     3,
		SessionPrefix: "rdpy",
	}, logger)
}

func TestTranslate_Connection(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00","type":"connection","src_ip":"192.168.1.100","src_port":45678,"client_name":"WORKSTATION1","screen_width":1920,"screen_height":1080,"color_depth":32}`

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
	if event.Data["client_name"] != "WORKSTATION1" {
		t.Errorf("Data[client_name] = %v, want %q", event.Data["client_name"], "WORKSTATION1")
	}
	if event.Data["protocol"] != "rdp" {
		t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], "rdp")
	}
}

func TestTranslate_Authentication(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:05","type":"authentication","src_ip":"192.168.1.100","src_port":45678,"username":"administrator","domain":"CORP","password":"Password1"}`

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
	if event.Data["username"] != "administrator" {
		t.Errorf("Data[username] = %v, want %q", event.Data["username"], "administrator")
	}
	if event.Data["domain"] != "CORP" {
		t.Errorf("Data[domain] = %v, want %q", event.Data["domain"], "CORP")
	}
	if event.Data["password"] != "Password1" {
		t.Errorf("Data[password] = %v, want %q", event.Data["password"], "Password1")
	}
	if event.Data["method"] != "rdp" {
		t.Errorf("Data[method] = %v, want %q", event.Data["method"], "rdp")
	}
}

func TestTranslate_Clipboard(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:10","type":"clipboard","src_ip":"192.168.1.100","src_port":45678,"data":"sensitive text from clipboard"}`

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
	if event.Data["clipboard_data"] != "sensitive text from clipboard" {
		t.Errorf("Data[clipboard_data] = %v, want %q", event.Data["clipboard_data"], "sensitive text from clipboard")
	}
	if event.Data["exfiltration"] != true {
		t.Errorf("Data[exfiltration] = %v, want true", event.Data["exfiltration"])
	}
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        rdpyEvent
		wantType     string
		wantSeverity string
		wantNil      bool
		checkData    map[string]any
	}{
		{
			name: "connection",
			input: rdpyEvent{
				Type:         "connection",
				SrcIP:        "10.0.0.1",
				SrcPort:      1234,
				ClientName:   "PC01",
				ScreenWidth:  1920,
				ScreenHeight: 1080,
				ColorDepth:   32,
			},
			wantType:     "connection",
			wantSeverity: "info",
			checkData: map[string]any{
				"client_name": "PC01",
				"protocol":    "rdp",
			},
		},
		{
			name: "authentication",
			input: rdpyEvent{
				Type:     "authentication",
				SrcIP:    "10.0.0.2",
				SrcPort:  2345,
				Username: "admin",
				Domain:   "DOMAIN",
				Password: "pass123",
			},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
			checkData: map[string]any{
				"username": "admin",
				"domain":   "DOMAIN",
				"method":   "rdp",
			},
		},
		{
			name: "clipboard",
			input: rdpyEvent{
				Type:    "clipboard",
				SrcIP:   "10.0.0.3",
				SrcPort: 3456,
				Data:    "secret data",
			},
			wantType:     "command.exec",
			wantSeverity: "high",
			checkData: map[string]any{
				"clipboard_data": "secret data",
				"exfiltration":   true,
			},
		},
		{
			name: "unknown_type_returns_nil",
			input: rdpyEvent{
				Type:    "unknown_event",
				SrcIP:   "10.0.0.4",
				SrcPort: 4567,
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
			if event.Adapter.Name != "rdpy" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "rdpy")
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

func TestTranslate_TimestampParsing(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name      string
		timestamp string
		wantYear  int
	}{
		{"valid_timestamp", "2026-01-15T10:30:00", 2026},
		{"invalid_timestamp", "not-a-timestamp", 0},
		{"empty_timestamp", "", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(rdpyEvent{
				Timestamp: tt.timestamp,
				Type:      "connection",
				SrcIP:     "10.0.0.1",
				SrcPort:   1234,
			})
			event, err := a.translate(raw)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantYear > 0 && event.Timestamp.Year() != tt.wantYear {
				t.Errorf("Timestamp.Year = %d, want %d", event.Timestamp.Year(), tt.wantYear)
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

func TestTranslate_SessionID(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00","type":"connection","src_ip":"10.0.0.1","src_port":5555,"client_name":"PC01","screen_width":1920,"screen_height":1080,"color_depth":32}`

	event, err := a.translate([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.SessionID != "rdpy-10.0.0.1-5555" {
		t.Errorf("SessionID = %q, want %q", event.SessionID, "rdpy-10.0.0.1-5555")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)

	if a.common.SessionPrefix != "rdpy" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "rdpy")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/rdpy/rdpy.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/rdpy/rdpy.json")
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "rdpy" {
		t.Errorf("Name() = %q, want %q", a.Name(), "rdpy")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/path/rdpy.json"}, adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)

	err := a.HealthCheck(context.Background())
	if err == nil {
		t.Error("expected error for nonexistent file")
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
		{"auth_attempt", "authentication", "cicdecoy.decoy.events.test-rdp-01.auth.attempt"},
		{"command_exec", "clipboard", "cicdecoy.decoy.events.test-rdp-01.command.exec"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(rdpyEvent{
				Type:    tt.eventType,
				SrcIP:   "10.0.0.1",
				SrcPort: 1234,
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

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := dir + "/rdpy.json"

	line := `{"timestamp":"2026-01-15T10:30:00","type":"connection","src_ip":"10.0.0.1","src_port":1234,"client_name":"PC01","screen_width":1920,"screen_height":1080,"color_depth":32}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "rdpy",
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
}

func TestTranslate_ScreenResolutionInData(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00","type":"connection","src_ip":"10.0.0.1","src_port":1234,"client_name":"PC01","screen_width":1920,"screen_height":1080,"color_depth":32}`

	event, err := a.translate([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if event.Data["screen_width"] != 1920 {
		t.Errorf("Data[screen_width] = %v, want %d", event.Data["screen_width"], 1920)
	}
	if event.Data["screen_height"] != 1080 {
		t.Errorf("Data[screen_height] = %v, want %d", event.Data["screen_height"], 1080)
	}
	if event.Data["color_depth"] != 32 {
		t.Errorf("Data[color_depth] = %v, want %d", event.Data["color_depth"], 32)
	}
}
