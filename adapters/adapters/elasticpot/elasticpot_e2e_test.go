package elasticpot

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

var elasticpotLogLines = []string{
	`{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","src_port":45678,"method":"GET","path":"/_search","query":"{\"query\":{\"match_all\":{}}}","user_agent":"python-requests/2.28.0"}`,
	`{"timestamp":"2026-01-15T10:30:05","src_ip":"192.168.1.100","src_port":45679,"method":"GET","path":"/_cat/indices","query":"","user_agent":"curl/7.68"}`,
	`{"timestamp":"2026-01-15T10:30:10","src_ip":"192.168.1.100","src_port":45680,"method":"PUT","path":"/malicious-index","query":"","user_agent":"python-requests/2.28.0"}`,
	`{"timestamp":"2026-01-15T10:30:15","src_ip":"192.168.1.100","src_port":45681,"method":"DELETE","path":"/important-data","query":"","user_agent":"curl/7.68"}`,
	`{"timestamp":"2026-01-15T10:30:20","src_ip":"192.168.1.100","src_port":45682,"method":"POST","path":"/_bulk","query":"","user_agent":"python-requests/2.28.0"}`,
	`{"timestamp":"2026-01-15T10:30:25","src_ip":"192.168.1.100","src_port":45683,"method":"GET","path":"/","query":"","user_agent":"Mozilla/5.0"}`,
}

func TestElasticpotE2E_TranslatePipeline(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "elastic-dmz-01",
		DecoyTier:     2,
		SessionPrefix: "elasticpot",
	}, logger)

	var events []schema.Event
	for i, line := range elasticpotLogLines {
		ev, err := a.translate([]byte(line))
		if err != nil {
			t.Fatalf("line %d: translate error: %v", i, err)
		}
		if ev == nil {
			t.Fatalf("line %d: expected event, got nil", i)
		}
		events = append(events, *ev)
	}

	if len(events) != len(elasticpotLogLines) {
		t.Fatalf("got %d events, want %d", len(events), len(elasticpotLogLines))
	}

	validSeverities := map[string]bool{
		"info": true, "low": true, "medium": true, "high": true, "critical": true,
	}

	for i, ev := range events {
		if !uuidRE.MatchString(ev.EventID) {
			t.Errorf("event %d: EventID %q is not a valid UUID", i, ev.EventID)
		}
		if ev.Timestamp.IsZero() {
			t.Errorf("event %d: Timestamp is zero", i)
		}
		if ev.Version != "1.0" {
			t.Errorf("event %d: Version = %q, want %q", i, ev.Version, "1.0")
		}
		if ev.Source.Decoy != "elastic-dmz-01" {
			t.Errorf("event %d: Source.Decoy = %q, want %q", i, ev.Source.Decoy, "elastic-dmz-01")
		}
		if ev.Source.Tier != 2 {
			t.Errorf("event %d: Source.Tier = %d, want %d", i, ev.Source.Tier, 2)
		}
		if !strings.HasPrefix(ev.SessionID, "elasticpot-") {
			t.Errorf("event %d: SessionID %q missing prefix", i, ev.SessionID)
		}
		if ev.SourceIP != "192.168.1.100" {
			t.Errorf("event %d: SourceIP = %q, want %q", i, ev.SourceIP, "192.168.1.100")
		}
		if ev.EventType != "command.exec" {
			t.Errorf("event %d: EventType = %q, want %q", i, ev.EventType, "command.exec")
		}
		if !validSeverities[ev.Severity] {
			t.Errorf("event %d: Severity %q is not valid", i, ev.Severity)
		}
		if ev.Data == nil {
			t.Errorf("event %d: Data is nil", i)
		}
		if ev.ContentHash != "" {
			t.Errorf("event %d: ContentHash should be empty", i)
		}
		if ev.Adapter.Name != "elasticpot" {
			t.Errorf("event %d: Adapter.Name = %q, want %q", i, ev.Adapter.Name, "elasticpot")
		}
	}

	t.Run("severity_classification", func(t *testing.T) {
		wantSeverities := []string{"medium", "medium", "high", "high", "high", "info"}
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
}

func TestElasticpotE2E_JSONRoundTrip(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "roundtrip-test",
		DecoyTier:     1,
		SessionPrefix: "elasticpot",
	}, logger)

	for i, line := range elasticpotLogLines {
		ev, err := a.translate([]byte(line))
		if err != nil {
			t.Fatalf("line %d: translate error: %v", i, err)
		}
		if ev == nil {
			t.Fatalf("line %d: nil event", i)
		}

		data, err := ev.JSON()
		if err != nil {
			t.Fatalf("line %d: JSON() error: %v", i, err)
		}

		var restored schema.Event
		if err := json.Unmarshal(data, &restored); err != nil {
			t.Fatalf("line %d: round-trip unmarshal error: %v", i, err)
		}
		if restored.EventID != ev.EventID {
			t.Errorf("line %d: round-trip EventID mismatch", i)
		}
		if restored.EventType != ev.EventType {
			t.Errorf("line %d: round-trip EventType mismatch", i)
		}
	}
}
