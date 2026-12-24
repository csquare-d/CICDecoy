package sentrypeer

import (
	"encoding/json"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"testing"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/schema"
)

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var sentrypeerLogLines = []string{
	`{"app_name":"sentrypeer","app_version":"3.0.0","event_timestamp":"2026-01-15 10:30:00","event_uuid":"abc-123","created_by_node_id":"node1","collected_method":"responsive","transport_type":"UDP","source_ip":"192.168.1.100","called_number":"0044123456789","sip_message":"INVITE sip:123@10.0.0.5","sip_method":"INVITE","sip_user_agent":"friendly-scanner"}`,
	`{"app_name":"sentrypeer","event_timestamp":"2026-01-15 10:30:05","event_uuid":"abc-124","transport_type":"TCP","source_ip":"192.168.1.100","sip_message":"REGISTER sip:10.0.0.5","sip_method":"REGISTER","sip_user_agent":"Asterisk PBX"}`,
	`{"app_name":"sentrypeer","event_timestamp":"2026-01-15 10:30:10","event_uuid":"abc-125","transport_type":"UDP","source_ip":"192.168.1.100","sip_message":"OPTIONS sip:10.0.0.5","sip_method":"OPTIONS","sip_user_agent":"friendly-scanner"}`,
	`{"app_name":"sentrypeer","event_timestamp":"2026-01-15 10:30:15","event_uuid":"abc-126","transport_type":"UDP","source_ip":"192.168.1.100","sip_message":"BYE sip:123@10.0.0.5","sip_method":"BYE","sip_user_agent":"friendly-scanner"}`,
}

func TestSentryPeerE2E_TranslatePipeline(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "voip-dmz-01",
		DecoyTier:     2,
		SessionPrefix: "sentrypeer",
	}, logger)

	var events []schema.Event
	for i, line := range sentrypeerLogLines {
		ev, err := a.translate([]byte(line))
		if err != nil {
			t.Fatalf("line %d: translate error: %v", i, err)
		}
		if ev == nil {
			t.Fatalf("line %d: expected event, got nil", i)
		}
		events = append(events, *ev)
	}

	if len(events) != len(sentrypeerLogLines) {
		t.Fatalf("got %d events, want %d", len(events), len(sentrypeerLogLines))
	}

	for i, ev := range events {
		if !uuidRE.MatchString(ev.EventID) {
			t.Errorf("event %d: EventID %q is not a valid UUID", i, ev.EventID)
		}
		if ev.Version != "1.0" {
			t.Errorf("event %d: Version = %q, want %q", i, ev.Version, "1.0")
		}
		if ev.Source.Decoy != "voip-dmz-01" {
			t.Errorf("event %d: Source.Decoy = %q", i, ev.Source.Decoy)
		}
		if !strings.HasPrefix(ev.SessionID, "sentrypeer-") {
			t.Errorf("event %d: SessionID %q missing prefix", i, ev.SessionID)
		}
		if ev.SourceIP != "192.168.1.100" {
			t.Errorf("event %d: SourceIP = %q", i, ev.SourceIP)
		}
		if ev.Data == nil {
			t.Errorf("event %d: Data is nil", i)
		}
		if ev.Adapter.Name != "sentrypeer" {
			t.Errorf("event %d: Adapter.Name = %q", i, ev.Adapter.Name)
		}
	}

	t.Run("event_type_mapping", func(t *testing.T) {
		wantTypes := []string{"command.exec", "auth.attempt", "connection", "command.exec"}
		for i, want := range wantTypes {
			if events[i].EventType != want {
				t.Errorf("event %d: EventType = %q, want %q", i, events[i].EventType, want)
			}
		}
	})

	t.Run("severity_classification", func(t *testing.T) {
		wantSeverities := []string{"high", "medium", "info", "info"}
		for i, want := range wantSeverities {
			if events[i].Severity != want {
				t.Errorf("event %d: Severity = %q, want %q", i, events[i].Severity, want)
			}
		}
	})
}

func TestSentryPeerE2E_JSONRoundTrip(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "roundtrip-test",
		DecoyTier:     1,
		SessionPrefix: "sentrypeer",
	}, logger)

	for i, line := range sentrypeerLogLines {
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
