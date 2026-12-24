package wordpot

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

var wordpotLogLines = []string{
	`{"timestamp":"2026-01-15T10:30:00","src_ip":"192.168.1.100","method":"POST","path":"/wp-login.php","user_agent":"WPScan v3.8","post_data":{"log":"admin","pwd":"password123"},"status":200}`,
	`{"timestamp":"2026-01-15T10:30:05","src_ip":"192.168.1.100","method":"GET","path":"/wp-content/plugins/revslider/temp/update_extract/revslider/","user_agent":"Mozilla/5.0","status":404}`,
	`{"timestamp":"2026-01-15T10:30:10","src_ip":"192.168.1.100","method":"POST","path":"/xmlrpc.php","user_agent":"curl/7.68","post_data":{"methodCall":"wp.getUsersBlogs"},"status":200}`,
	`{"timestamp":"2026-01-15T10:30:15","src_ip":"192.168.1.100","method":"GET","path":"/wp-content/themes/twentytwenty/style.css","user_agent":"Mozilla/5.0","status":200}`,
	`{"timestamp":"2026-01-15T10:30:20","src_ip":"192.168.1.100","method":"GET","path":"/readme.html","user_agent":"Mozilla/5.0","status":200}`,
}

func TestWordpotE2E_TranslatePipeline(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "wordpress-trap-01",
		DecoyTier:     2,
		SessionPrefix: "wordpot",
	}, logger)

	var events []schema.Event
	for i, line := range wordpotLogLines {
		ev, err := a.translate([]byte(line))
		if err != nil {
			t.Fatalf("line %d: translate error: %v", i, err)
		}
		if ev == nil {
			t.Fatalf("line %d: expected event, got nil", i)
		}
		events = append(events, *ev)
	}

	if len(events) != len(wordpotLogLines) {
		t.Fatalf("got %d events, want %d", len(events), len(wordpotLogLines))
	}

	for i, ev := range events {
		if !uuidRE.MatchString(ev.EventID) {
			t.Errorf("event %d: EventID %q is not a valid UUID", i, ev.EventID)
		}
		if ev.Version != "1.0" {
			t.Errorf("event %d: Version = %q", i, ev.Version)
		}
		if ev.Source.Decoy != "wordpress-trap-01" {
			t.Errorf("event %d: Source.Decoy = %q", i, ev.Source.Decoy)
		}
		if !strings.HasPrefix(ev.SessionID, "wordpot-") {
			t.Errorf("event %d: SessionID %q missing prefix", i, ev.SessionID)
		}
		if ev.SourceIP != "192.168.1.100" {
			t.Errorf("event %d: SourceIP = %q", i, ev.SourceIP)
		}
		if ev.Data == nil {
			t.Errorf("event %d: Data is nil", i)
		}
		if ev.Adapter.Name != "wordpot" {
			t.Errorf("event %d: Adapter.Name = %q", i, ev.Adapter.Name)
		}
	}

	t.Run("event_type_mapping", func(t *testing.T) {
		wantTypes := []string{"auth.attempt", "command.exec", "command.exec", "command.exec", "command.exec"}
		for i, want := range wantTypes {
			if events[i].EventType != want {
				t.Errorf("event %d: EventType = %q, want %q", i, events[i].EventType, want)
			}
		}
	})

	t.Run("severity_classification", func(t *testing.T) {
		wantSeverities := []string{"medium", "medium", "high", "medium", "info"}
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

	t.Run("xmlrpc_brute_force_flag", func(t *testing.T) {
		ev := events[2]
		if ev.Data["brute_force_vector"] != true {
			t.Errorf("brute_force_vector = %v, want true", ev.Data["brute_force_vector"])
		}
	})

	t.Run("plugin_scan_type", func(t *testing.T) {
		ev := events[1]
		if ev.Data["scan_type"] != "plugin_theme_enum" {
			t.Errorf("scan_type = %v, want %q", ev.Data["scan_type"], "plugin_theme_enum")
		}
	})
}

func TestWordpotE2E_JSONRoundTrip(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "roundtrip-test",
		DecoyTier:     1,
		SessionPrefix: "wordpot",
	}, logger)

	for i, line := range wordpotLogLines {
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
