package hellpot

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

var hellpotLogLines = []string{
	`{"time":"2026-01-15T10:30:00Z","src":"203.0.113.10:50000","path":"/wp-login.php","method":"GET","user_agent":"WPScan v3.8","bytes_sent":1048576,"duration_ms":30000,"status":"tarpit"}`,
	`{"time":"2026-01-15T10:30:05Z","src":"198.51.100.20:51000","path":"/admin","method":"GET","user_agent":"Nikto/2.1","bytes_sent":500,"duration_ms":5000,"status":"tarpit"}`,
	`{"time":"2026-01-15T10:30:10Z","src":"185.220.101.1:52000","path":"/.env","method":"GET","user_agent":"curl/7.68","bytes_sent":2097152,"duration_ms":90000,"status":"tarpit"}`,
	`{"time":"2026-01-15T10:30:15Z","src":"10.0.0.5:53000","path":"/robots.txt","method":"GET","user_agent":"Googlebot","bytes_sent":100,"duration_ms":1000,"status":"tarpit"}`,
}

func TestHellPotE2E_TranslatePipeline(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "web-tarpit-01",
		DecoyTier:     1,
		SessionPrefix: "hellpot",
	}, logger)

	var events []schema.Event
	for i, line := range hellpotLogLines {
		ev, err := a.translate([]byte(line))
		if err != nil {
			t.Fatalf("line %d: translate error: %v", i, err)
		}
		if ev == nil {
			t.Fatalf("line %d: expected event, got nil", i)
		}
		events = append(events, *ev)
	}

	if len(events) != len(hellpotLogLines) {
		t.Fatalf("got %d events, want %d", len(events), len(hellpotLogLines))
	}

	for i, ev := range events {
		t.Run(hellpotLogLines[i][:40], func(t *testing.T) {
			if !uuidRE.MatchString(ev.EventID) {
				t.Errorf("event %d: EventID %q is not a valid UUID", i, ev.EventID)
			}
			if ev.Timestamp.IsZero() {
				t.Errorf("event %d: Timestamp is zero", i)
			}
			if ev.Version != "1.0" {
				t.Errorf("event %d: Version = %q, want %q", i, ev.Version, "1.0")
			}
			if ev.Source.Decoy != "web-tarpit-01" {
				t.Errorf("event %d: Source.Decoy = %q, want %q", i, ev.Source.Decoy, "web-tarpit-01")
			}
			if !strings.HasPrefix(ev.SessionID, "hellpot-") {
				t.Errorf("event %d: SessionID %q missing prefix", i, ev.SessionID)
			}
			if ev.EventType != "connection" {
				t.Errorf("event %d: EventType = %q, want %q", i, ev.EventType, "connection")
			}
			if ev.Data == nil {
				t.Errorf("event %d: Data is nil", i)
			}
			if ev.ContentHash != "" {
				t.Errorf("event %d: ContentHash should be empty", i)
			}
			if ev.Adapter.Name != "hellpot" {
				t.Errorf("event %d: Adapter.Name = %q, want %q", i, ev.Adapter.Name, "hellpot")
			}
		})
	}

	t.Run("severity_classification", func(t *testing.T) {
		wantSeverities := []string{
			"medium", // 30s
			"info",   // 5s
			"high",   // 90s
			"info",   // 1s
		}
		for i, want := range wantSeverities {
			if events[i].Severity != want {
				t.Errorf("event %d: Severity = %q, want %q", i, events[i].Severity, want)
			}
		}
	})

	t.Run("bytes_sent_preserved", func(t *testing.T) {
		ev := events[0]
		if ev.Data["bytes_sent"] != int64(1048576) {
			t.Errorf("bytes_sent = %v, want 1048576", ev.Data["bytes_sent"])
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

func TestHellPotE2E_StartContextCancellation(t *testing.T) {
	dir := t.TempDir()
	logPath := dir + "/hellpot.json"

	f, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create temp log: %v", err)
	}
	f.Close()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath}, adapter.Config{
		DecoyName:     "e2e-hellpot",
		DecoyTier:     1,
		SessionPrefix: "hellpot",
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

func TestHellPotE2E_JSONRoundTrip(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "roundtrip-test",
		DecoyTier:     1,
		SessionPrefix: "hellpot",
	}, logger)

	for i, line := range hellpotLogLines {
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
