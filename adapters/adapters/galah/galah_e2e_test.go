package galah

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/schema"
)

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var galahLogLines = []string{
	`{"timestamp":"2026-01-15T10:30:00Z","src_ip":"192.168.1.100","src_port":45678,"method":"GET","path":"/admin","headers":{"User-Agent":"Mozilla/5.0"},"response_status":200,"llm_model":"gpt-3.5","rule_matched":"admin_panel","attack_detected":true,"attack_type":"path_traversal"}`,
	`{"timestamp":"2026-01-15T10:30:05Z","src_ip":"10.0.0.50","src_port":12345,"method":"POST","path":"/wp-login.php","headers":{"User-Agent":"WPScan"},"response_status":200,"llm_model":"gpt-4","attack_detected":false}`,
	`{"timestamp":"2026-01-15T10:30:10Z","src_ip":"172.16.0.1","src_port":9999,"method":"GET","path":"/index.html","headers":{"User-Agent":"Googlebot"},"response_status":200,"llm_model":"gpt-3.5","attack_detected":false}`,
	`{"timestamp":"2026-01-15T10:30:15Z","src_ip":"203.0.113.5","src_port":8888,"method":"POST","path":"/auth/token","headers":{"User-Agent":"python-requests"},"response_status":401,"llm_model":"gpt-4","rule_matched":"auth_endpoint","attack_detected":true,"attack_type":"credential_stuffing"}`,
}

func TestGalahE2E_TranslatePipeline(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "llm-web-01",
		DecoyTier:     3,
		SessionPrefix: "galah",
	}, logger)

	var events []schema.Event
	for i, line := range galahLogLines {
		ev, err := a.translate([]byte(line))
		if err != nil {
			t.Fatalf("line %d: translate error: %v", i, err)
		}
		if ev == nil {
			t.Fatalf("line %d: expected event, got nil", i)
		}
		events = append(events, *ev)
	}

	if len(events) != len(galahLogLines) {
		t.Fatalf("got %d events, want %d", len(events), len(galahLogLines))
	}

	for i, ev := range events {
		t.Run(galahLogLines[i][:40], func(t *testing.T) {
			if !uuidRE.MatchString(ev.EventID) {
				t.Errorf("event %d: EventID %q is not a valid UUID", i, ev.EventID)
			}
			if ev.Timestamp.IsZero() {
				t.Errorf("event %d: Timestamp is zero", i)
			}
			if ev.Version != "1.0" {
				t.Errorf("event %d: Version = %q, want %q", i, ev.Version, "1.0")
			}
			if ev.Source.Decoy != "llm-web-01" {
				t.Errorf("event %d: Source.Decoy = %q, want %q", i, ev.Source.Decoy, "llm-web-01")
			}
			if ev.Source.Tier != 3 {
				t.Errorf("event %d: Source.Tier = %d, want %d", i, ev.Source.Tier, 3)
			}
			if !strings.HasPrefix(ev.SessionID, "galah-") {
				t.Errorf("event %d: SessionID %q missing prefix", i, ev.SessionID)
			}
			if ev.Data == nil {
				t.Errorf("event %d: Data is nil", i)
			}
			if ev.ContentHash != "" {
				t.Errorf("event %d: ContentHash should be empty", i)
			}
			if ev.Adapter.Name != "galah" {
				t.Errorf("event %d: Adapter.Name = %q, want %q", i, ev.Adapter.Name, "galah")
			}
		})
	}

	t.Run("event_type_mapping", func(t *testing.T) {
		wantTypes := []string{
			"command.exec", // attack_detected=true
			"auth.attempt", // /wp-login.php
			"connection",   // /index.html
			"command.exec", // attack_detected=true on /auth
		}
		for i, want := range wantTypes {
			if events[i].EventType != want {
				t.Errorf("event %d: EventType = %q, want %q", i, events[i].EventType, want)
			}
		}
	})

	t.Run("severity_classification", func(t *testing.T) {
		wantSeverities := []string{
			"high",   // attack
			"medium", // login path
			"info",   // generic
			"high",   // attack
		}
		for i, want := range wantSeverities {
			if events[i].Severity != want {
				t.Errorf("event %d: Severity = %q, want %q", i, events[i].Severity, want)
			}
		}
	})

	t.Run("attack_type_captured", func(t *testing.T) {
		ev := events[0]
		if ev.Data["attack_type"] != "path_traversal" {
			t.Errorf("attack_type = %v, want %q", ev.Data["attack_type"], "path_traversal")
		}
	})

	t.Run("timestamps_parsed_correctly", func(t *testing.T) {
		for i, ev := range events {
			if ev.Timestamp.Year() != 2026 {
				t.Errorf("event %d: Timestamp.Year = %d, want 2026", i, ev.Timestamp.Year())
			}
		}
	})
}

func TestGalahE2E_StartContextCancellation(t *testing.T) {
	dir := t.TempDir()
	logPath := dir + "/galah.json"

	f, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create temp log: %v", err)
	}
	f.Close()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath}, adapter.Config{
		DecoyName:     "e2e-galah",
		DecoyTier:     2,
		SessionPrefix: "galah",
	}, logger)

	events := make(chan schema.Event, 100)
	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)
	go func() {
		errCh <- a.Start(ctx, events)
	}()

	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if err != context.Canceled {
			t.Errorf("Start() error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start() did not return after context cancellation")
	}
}

func TestGalahE2E_JSONRoundTrip(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "roundtrip-test",
		DecoyTier:     1,
		SessionPrefix: "galah",
	}, logger)

	for i, line := range galahLogLines {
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
