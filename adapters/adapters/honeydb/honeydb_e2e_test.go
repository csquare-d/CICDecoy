package honeydb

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

var honeydbLogLines = []string{
	`{"date":"2026-01-15","time":"10:30:00","millisecond":"123","session":"abc123","protocol":"tcp","event":"CONNECT","local_host":"10.0.0.5","local_port":8080,"remote_host":"192.168.1.100","remote_port":45678,"data":"","bytes":0,"data_hash":""}`,
	`{"date":"2026-01-15","time":"10:30:05","millisecond":"456","session":"abc123","protocol":"tcp","event":"DATA","local_host":"10.0.0.5","local_port":8080,"remote_host":"192.168.1.100","remote_port":45678,"data":"GET / HTTP/1.1","bytes":14,"data_hash":"abc123"}`,
	`{"date":"2026-01-15","time":"10:30:10","millisecond":"789","session":"abc123","protocol":"tcp","event":"CLOSE","local_host":"10.0.0.5","local_port":8080,"remote_host":"192.168.1.100","remote_port":45678,"data":"","bytes":0,"data_hash":""}`,
}

func TestHoneyDBE2E_TranslatePipeline(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "honeypot-tcp-01",
		DecoyTier:     1,
		SessionPrefix: "honeydb",
	}, logger)

	var events []schema.Event
	for i, line := range honeydbLogLines {
		ev, err := a.translate([]byte(line))
		if err != nil {
			t.Fatalf("line %d: translate error: %v", i, err)
		}
		if ev == nil {
			t.Fatalf("line %d: expected event, got nil", i)
		}
		events = append(events, *ev)
	}

	if len(events) != len(honeydbLogLines) {
		t.Fatalf("got %d events, want %d", len(events), len(honeydbLogLines))
	}

	for i, ev := range events {
		if !uuidRE.MatchString(ev.EventID) {
			t.Errorf("event %d: EventID %q is not a valid UUID", i, ev.EventID)
		}
		if ev.Version != "1.0" {
			t.Errorf("event %d: Version = %q", i, ev.Version)
		}
		if ev.Source.Decoy != "honeypot-tcp-01" {
			t.Errorf("event %d: Source.Decoy = %q", i, ev.Source.Decoy)
		}
		if !strings.HasPrefix(ev.SessionID, "honeydb-") {
			t.Errorf("event %d: SessionID %q missing prefix", i, ev.SessionID)
		}
		if ev.SourceIP != "192.168.1.100" {
			t.Errorf("event %d: SourceIP = %q", i, ev.SourceIP)
		}
		if ev.Data == nil {
			t.Errorf("event %d: Data is nil", i)
		}
		if ev.Adapter.Name != "honeydb" {
			t.Errorf("event %d: Adapter.Name = %q", i, ev.Adapter.Name)
		}
	}

	t.Run("event_type_mapping", func(t *testing.T) {
		wantTypes := []string{"connection", "command.exec", "session.closed"}
		for i, want := range wantTypes {
			if events[i].EventType != want {
				t.Errorf("event %d: EventType = %q, want %q", i, events[i].EventType, want)
			}
		}
	})

	t.Run("severity_classification", func(t *testing.T) {
		wantSeverities := []string{"info", "medium", "info"}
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

	t.Run("data_event_payload", func(t *testing.T) {
		ev := events[1]
		if ev.Data["data"] != "GET / HTTP/1.1" {
			t.Errorf("data = %v, want %q", ev.Data["data"], "GET / HTTP/1.1")
		}
		if ev.Data["protocol"] != "tcp" {
			t.Errorf("protocol = %v, want %q", ev.Data["protocol"], "tcp")
		}
	})
}

func TestHoneyDBE2E_JSONRoundTrip(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "roundtrip-test",
		DecoyTier:     1,
		SessionPrefix: "honeydb",
	}, logger)

	for i, line := range honeydbLogLines {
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
