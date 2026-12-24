package miniprint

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

var miniprintLogLines = []string{
	`{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","src_port":45678,"operation":"Get-Printer-Attributes","uri":"ipp://10.0.0.5/printers/default"}`,
	`{"timestamp":"2026-01-15T10:30:05","src_ip":"192.168.1.100","src_port":45679,"operation":"Print-Job","uri":"ipp://10.0.0.5/printers/default","document_name":"malicious.ps"}`,
	`{"timestamp":"2026-01-15T10:30:10","src_ip":"192.168.1.100","src_port":45680,"operation":"Get-Jobs","uri":"ipp://10.0.0.5/printers/default"}`,
	`{"timestamp":"2026-01-15T10:30:15","src_ip":"192.168.1.100","src_port":45681,"operation":"Cancel-Job","uri":"ipp://10.0.0.5/printers/default"}`,
}

func TestMiniprintE2E_TranslatePipeline(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "printer-trap-01",
		DecoyTier:     1,
		SessionPrefix: "miniprint",
	}, logger)

	var events []schema.Event
	for i, line := range miniprintLogLines {
		ev, err := a.translate([]byte(line))
		if err != nil {
			t.Fatalf("line %d: translate error: %v", i, err)
		}
		if ev == nil {
			t.Fatalf("line %d: expected event, got nil", i)
		}
		events = append(events, *ev)
	}

	if len(events) != len(miniprintLogLines) {
		t.Fatalf("got %d events, want %d", len(events), len(miniprintLogLines))
	}

	for i, ev := range events {
		if !uuidRE.MatchString(ev.EventID) {
			t.Errorf("event %d: EventID %q is not a valid UUID", i, ev.EventID)
		}
		if ev.Version != "1.0" {
			t.Errorf("event %d: Version = %q", i, ev.Version)
		}
		if ev.Source.Decoy != "printer-trap-01" {
			t.Errorf("event %d: Source.Decoy = %q", i, ev.Source.Decoy)
		}
		if !strings.HasPrefix(ev.SessionID, "miniprint-") {
			t.Errorf("event %d: SessionID %q missing prefix", i, ev.SessionID)
		}
		if ev.SourceIP != "192.168.1.100" {
			t.Errorf("event %d: SourceIP = %q", i, ev.SourceIP)
		}
		if ev.Data == nil {
			t.Errorf("event %d: Data is nil", i)
		}
		if ev.Adapter.Name != "miniprint" {
			t.Errorf("event %d: Adapter.Name = %q", i, ev.Adapter.Name)
		}
	}

	t.Run("event_type_mapping", func(t *testing.T) {
		wantTypes := []string{"connection", "file.access", "connection", "command.exec"}
		for i, want := range wantTypes {
			if events[i].EventType != want {
				t.Errorf("event %d: EventType = %q, want %q", i, events[i].EventType, want)
			}
		}
	})

	t.Run("severity_classification", func(t *testing.T) {
		wantSeverities := []string{"info", "high", "info", "info"}
		for i, want := range wantSeverities {
			if events[i].Severity != want {
				t.Errorf("event %d: Severity = %q, want %q", i, events[i].Severity, want)
			}
		}
	})

	t.Run("timestamps_parsed", func(t *testing.T) {
		for i, ev := range events {
			if ev.Timestamp.Year() != 2026 || ev.Timestamp.Month() != time.January {
				t.Errorf("event %d: unexpected timestamp %v", i, ev.Timestamp)
			}
		}
	})

	t.Run("print_job_data", func(t *testing.T) {
		ev := events[1]
		if ev.Data["document_name"] != "malicious.ps" {
			t.Errorf("document_name = %v, want %q", ev.Data["document_name"], "malicious.ps")
		}
		if ev.Data["access_type"] != "upload" {
			t.Errorf("access_type = %v, want %q", ev.Data["access_type"], "upload")
		}
	})

	t.Run("recon_flag", func(t *testing.T) {
		if events[0].Data["recon"] != true {
			t.Errorf("event 0: recon = %v, want true", events[0].Data["recon"])
		}
		if events[2].Data["recon"] != true {
			t.Errorf("event 2: recon = %v, want true", events[2].Data["recon"])
		}
	})
}

func TestMiniprintE2E_JSONRoundTrip(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "roundtrip-test",
		DecoyTier:     1,
		SessionPrefix: "miniprint",
	}, logger)

	for i, line := range miniprintLogLines {
		ev, err := a.translate([]byte(line))
		if err != nil {
			t.Fatalf("line %d: translate error: %v", i, err)
		}
		data, err := ev.JSON()
		if err != nil {
			t.Fatalf("line %d: JSON() error: %v", i, err)
		}
		var restored schema.Event
		if err := json.Unmarshal(data, &restored); err != nil {
			t.Fatalf("line %d: round-trip unmarshal error: %v", i, err)
		}
		if restored.EventType != ev.EventType {
			t.Errorf("line %d: round-trip EventType mismatch", i)
		}
	}
}
