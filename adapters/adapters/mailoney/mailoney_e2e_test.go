package mailoney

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

var mailoneyLogLines = []string{
	"2026-01-15 10:30:00 - 192.168.1.100:45678 - HELO evil.com",
	"2026-01-15 10:30:01 - 192.168.1.100:45678 - MAIL FROM:<attacker@evil.com>",
	"2026-01-15 10:30:02 - 192.168.1.100:45678 - RCPT TO:<admin@target.com>",
	"2026-01-15 10:30:03 - 192.168.1.100:45678 - DATA",
	"2026-01-15 10:30:05 - 192.168.1.100:45678 - AUTH LOGIN dXNlcm5hbWU=",
}

// TestMailoneyE2E_TranslatePipeline exercises the full adapter translation
// pipeline with realistic Mailoney log lines.
func TestMailoneyE2E_TranslatePipeline(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "smtp-honeypot-01",
		DecoyTier:     2,
		SessionPrefix: "mailoney",
	}, logger)

	var events []schema.Event
	for i, line := range mailoneyLogLines {
		ev, err := a.translate(line)
		if err != nil {
			t.Fatalf("line %d: translate error: %v", i, err)
		}
		if ev == nil {
			t.Fatalf("line %d: expected event, got nil", i)
		}
		events = append(events, *ev)
	}

	if len(events) != len(mailoneyLogLines) {
		t.Fatalf("got %d events, want %d", len(events), len(mailoneyLogLines))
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
		t.Run("contract_check_"+mailoneyLogLines[i][22:], func(t *testing.T) {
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
			if ev.Source.Decoy != "smtp-honeypot-01" {
				t.Errorf("event %d: Source.Decoy = %q, want %q", i, ev.Source.Decoy, "smtp-honeypot-01")
			}
			if ev.Source.Tier != 2 {
				t.Errorf("event %d: Source.Tier = %d, want %d", i, ev.Source.Tier, 2)
			}
			if !strings.HasPrefix(ev.SessionID, "mailoney-") {
				t.Errorf("event %d: SessionID %q does not start with %q", i, ev.SessionID, "mailoney-")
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
			if ev.Adapter.Name != "mailoney" {
				t.Errorf("event %d: Adapter.Name = %q, want %q", i, ev.Adapter.Name, "mailoney")
			}
		})
	}

	t.Run("event_type_mapping", func(t *testing.T) {
		wantTypes := []string{
			"connection",   // HELO
			"command.exec", // MAIL FROM
			"command.exec", // RCPT TO
			"command.exec", // DATA
			"auth.attempt", // AUTH
		}
		for i, want := range wantTypes {
			if events[i].EventType != want {
				t.Errorf("event %d: EventType = %q, want %q", i, events[i].EventType, want)
			}
		}
	})

	t.Run("severity_classification", func(t *testing.T) {
		wantSeverities := []string{
			"info",   // HELO
			"info",   // MAIL FROM
			"info",   // RCPT TO
			"medium", // DATA
			"medium", // AUTH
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

	t.Run("helo_data", func(t *testing.T) {
		ev := events[0]
		if ev.Data["hostname"] != "evil.com" {
			t.Errorf("hostname = %v, want %q", ev.Data["hostname"], "evil.com")
		}
		if ev.Data["protocol"] != "smtp" {
			t.Errorf("protocol = %v, want %q", ev.Data["protocol"], "smtp")
		}
	})

	t.Run("mail_from_data", func(t *testing.T) {
		ev := events[1]
		if ev.Data["sender"] != "attacker@evil.com" {
			t.Errorf("sender = %v, want %q", ev.Data["sender"], "attacker@evil.com")
		}
	})

	t.Run("rcpt_to_data", func(t *testing.T) {
		ev := events[2]
		if ev.Data["recipient"] != "admin@target.com" {
			t.Errorf("recipient = %v, want %q", ev.Data["recipient"], "admin@target.com")
		}
	})

	t.Run("auth_base64_decoded", func(t *testing.T) {
		ev := events[4]
		if ev.Data["credential"] != "username" {
			t.Errorf("credential = %v, want %q (base64-decoded)", ev.Data["credential"], "username")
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
