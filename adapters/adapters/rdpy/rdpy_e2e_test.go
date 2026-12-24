package rdpy

import (
	"encoding/json"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/schema"
)

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var rdpyLogLines = []string{
	`{"timestamp":"2026-01-15T10:30:00","type":"connection","src_ip":"192.168.1.100","src_port":45678,"client_name":"WORKSTATION1","screen_width":1920,"screen_height":1080,"color_depth":32}`,
	`{"timestamp":"2026-01-15T10:30:05","type":"authentication","src_ip":"192.168.1.100","src_port":45678,"username":"administrator","domain":"CORP","password":"Password1"}`,
	`{"timestamp":"2026-01-15T10:30:10","type":"clipboard","src_ip":"192.168.1.100","src_port":45678,"data":"sensitive text from clipboard"}`,
}

// TestRDPYE2E_TranslatePipeline exercises the full adapter translation
// pipeline with realistic RDPY JSON log lines.
func TestRDPYE2E_TranslatePipeline(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "rdp-honeypot-01",
		DecoyTier:     3,
		SessionPrefix: "rdpy",
	}, logger)

	var events []schema.Event
	for i, line := range rdpyLogLines {
		ev, err := a.translate([]byte(line))
		if err != nil {
			t.Fatalf("line %d: translate error: %v", i, err)
		}
		if ev == nil {
			t.Fatalf("line %d: expected event, got nil", i)
		}
		events = append(events, *ev)
	}

	if len(events) != len(rdpyLogLines) {
		t.Fatalf("got %d events, want %d", len(events), len(rdpyLogLines))
	}

	validEventTypes := map[string]bool{
		"connection": true, "auth.attempt": true, "command.exec": true,
		"file.access": true, "session.closed": true, "alert": true,
		"auth.success": true, "auth.failure": true, "honeytoken.triggered": true,
	}
	validSeverities := map[string]bool{
		"info": true, "low": true, "medium": true, "high": true, "critical": true,
	}

	for i, ev := range events {
		t.Run("contract_check_"+rdpyLogLines[i][:40], func(t *testing.T) {
			t.Helper()

			if !uuidRE.MatchString(ev.EventID) {
				t.Errorf("event %d: EventID %q is not a valid UUID", i, ev.EventID)
			}
			if ev.Timestamp.IsZero() {
				t.Errorf("event %d: Timestamp is zero", i)
			}
			if ev.Version != "1.0" {
				t.Errorf("event %d: Version = %q, want %q", i, ev.Version, "1.0")
			}
			if ev.Source.Decoy != "rdp-honeypot-01" {
				t.Errorf("event %d: Source.Decoy = %q, want %q", i, ev.Source.Decoy, "rdp-honeypot-01")
			}
			if ev.Source.Tier != 3 {
				t.Errorf("event %d: Source.Tier = %d, want %d", i, ev.Source.Tier, 3)
			}
			if !strings.HasPrefix(ev.SessionID, "rdpy-") {
				t.Errorf("event %d: SessionID %q does not start with %q", i, ev.SessionID, "rdpy-")
			}
			if ev.SourceIP != "192.168.1.100" {
				t.Errorf("event %d: SourceIP = %q, want %q", i, ev.SourceIP, "192.168.1.100")
			}
			if !validEventTypes[ev.EventType] {
				t.Errorf("event %d: EventType %q is not valid", i, ev.EventType)
			}
			if !validSeverities[ev.Severity] {
				t.Errorf("event %d: Severity %q is not valid", i, ev.Severity)
			}
			if ev.Data == nil {
				t.Errorf("event %d: Data is nil", i)
			}
			if ev.ContentHash != "" {
				t.Errorf("event %d: ContentHash should be empty, got %q", i, ev.ContentHash)
			}
			if ev.Adapter.Name != "rdpy" {
				t.Errorf("event %d: Adapter.Name = %q, want %q", i, ev.Adapter.Name, "rdpy")
			}
		})
	}

	t.Run("event_type_mapping", func(t *testing.T) {
		wantTypes := []string{
			"connection",   // connection
			"auth.attempt", // authentication
			"command.exec", // clipboard
		}
		for i, want := range wantTypes {
			if events[i].EventType != want {
				t.Errorf("event %d: EventType = %q, want %q", i, events[i].EventType, want)
			}
		}
	})

	t.Run("severity_classification", func(t *testing.T) {
		wantSeverities := []string{
			"info",   // connection
			"medium", // authentication
			"high",   // clipboard exfiltration
		}
		for i, want := range wantSeverities {
			if events[i].Severity != want {
				t.Errorf("event %d: Severity = %q, want %q", i, events[i].Severity, want)
			}
		}
	})

	t.Run("timestamps_parsed_correctly", func(t *testing.T) {
		for i, ev := range events {
			if ev.Timestamp.Year() != 2026 {
				t.Errorf("event %d: Timestamp.Year = %d, want 2026", i, ev.Timestamp.Year())
			}
			if ev.Timestamp.Month() != time.January {
				t.Errorf("event %d: Timestamp.Month = %v, want January", i, ev.Timestamp.Month())
			}
		}
	})

	t.Run("connection_has_rdp_details", func(t *testing.T) {
		ev := events[0]
		if ev.Data["client_name"] != "WORKSTATION1" {
			t.Errorf("client_name = %v, want %q", ev.Data["client_name"], "WORKSTATION1")
		}
		if ev.Data["screen_width"] != 1920 {
			t.Errorf("screen_width = %v, want %d", ev.Data["screen_width"], 1920)
		}
		if ev.Data["screen_height"] != 1080 {
			t.Errorf("screen_height = %v, want %d", ev.Data["screen_height"], 1080)
		}
		if ev.Data["color_depth"] != 32 {
			t.Errorf("color_depth = %v, want %d", ev.Data["color_depth"], 32)
		}
	})

	t.Run("auth_has_domain", func(t *testing.T) {
		ev := events[1]
		if ev.Data["domain"] != "CORP" {
			t.Errorf("domain = %v, want %q", ev.Data["domain"], "CORP")
		}
	})

	t.Run("json_round_trip", func(t *testing.T) {
		for i, ev := range events {
			data, err := ev.JSON()
			if err != nil {
				t.Fatalf("event %d: JSON() error: %v", i, err)
			}
			var restored schema.Event
			if err := json.Unmarshal(data, &restored); err != nil {
				t.Fatalf("event %d: round-trip unmarshal error: %v", i, err)
			}
			if restored.EventID != ev.EventID {
				t.Errorf("event %d: round-trip EventID mismatch", i)
			}
			if restored.EventType != ev.EventType {
				t.Errorf("event %d: round-trip EventType mismatch: %q vs %q", i, restored.EventType, ev.EventType)
			}
		}
	})
}
