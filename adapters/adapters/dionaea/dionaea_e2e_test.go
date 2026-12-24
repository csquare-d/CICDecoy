package dionaea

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

// dionaeaLogLines contains realistic Dionaea JSON log entries.
var dionaeaLogLines = []string{
	`{"type":"connection","timestamp":"2026-01-15 10:30:00","connection":12345,"remote_host":"192.168.1.200","remote_port":54321,"local_host":"10.0.0.5","local_port":445,"protocol":"smbd","transport":"tcp"}`,
	`{"type":"login","timestamp":"2026-01-15 10:30:05","connection":12345,"remote_host":"192.168.1.200","remote_port":54321,"username":"admin","password":"Password1","protocol":"smbd","action":"reject"}`,
	`{"type":"login","timestamp":"2026-01-15 10:30:08","connection":12345,"remote_host":"192.168.1.200","remote_port":54321,"username":"admin","password":"letmein","protocol":"smbd","action":"accept"}`,
	`{"type":"download","timestamp":"2026-01-15 10:30:10","connection":12345,"remote_host":"192.168.1.200","remote_port":54321,"url":"tftp://192.168.1.200/malware.exe","md5hash":"d41d8cd98f00b204e9800998ecf8427e","sha512hash":"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce","protocol":"smbd"}`,
	`{"type":"connection","timestamp":"2026-01-15 10:31:00","connection":12346,"remote_host":"10.0.0.99","remote_port":33001,"local_host":"10.0.0.5","local_port":3306,"protocol":"mysqld","transport":"tcp"}`,
	`{"type":"login","timestamp":"2026-01-15 10:31:02","connection":12346,"remote_host":"10.0.0.99","remote_port":33001,"username":"root","password":"root","protocol":"mysqld","action":"login"}`,
}

// TestDionaeaE2E_TranslatePipeline exercises the full adapter translation
// pipeline with realistic Dionaea JSON input.
func TestDionaeaE2E_TranslatePipeline(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "smb-fileshare-02",
		DecoyTier:     2,
		SessionPrefix: "dionaea",
	}, logger)

	var events []schema.Event
	for i, line := range dionaeaLogLines {
		ev, err := a.translate([]byte(line))
		if err != nil {
			t.Fatalf("line %d: translate error: %v", i, err)
		}
		if ev == nil {
			t.Fatalf("line %d: expected event, got nil", i)
		}
		events = append(events, *ev)
	}

	if len(events) != len(dionaeaLogLines) {
		t.Fatalf("got %d events, want %d", len(events), len(dionaeaLogLines))
	}

	// -- Verify common contract properties for every event ----------------

	validEventTypes := map[string]bool{
		"connection": true, "auth.attempt": true, "auth.success": true,
		"auth.failure": true, "command.exec": true, "file.access": true,
		"alert": true, "honeytoken.triggered": true, "session.closed": true,
	}
	validSeverities := map[string]bool{
		"info": true, "low": true, "medium": true, "high": true, "critical": true,
	}

	for i, ev := range events {
		t.Run(dionaeaLogLines[i][:50], func(t *testing.T) {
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
			if ev.Source.Decoy != "smb-fileshare-02" {
				t.Errorf("event %d: Source.Decoy = %q, want %q", i, ev.Source.Decoy, "smb-fileshare-02")
			}
			if ev.Source.Tier != 2 {
				t.Errorf("event %d: Source.Tier = %d, want %d", i, ev.Source.Tier, 2)
			}
			if !strings.HasPrefix(ev.SessionID, "dionaea-") {
				t.Errorf("event %d: SessionID %q does not start with %q", i, ev.SessionID, "dionaea-")
			}
			if ev.SourceIP == "" {
				t.Errorf("event %d: SourceIP is empty", i)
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
			if ev.Adapter.Name != "dionaea" {
				t.Errorf("event %d: Adapter.Name = %q, want %q", i, ev.Adapter.Name, "dionaea")
			}
		})
	}

	// -- Verify event-specific translations --------------------------------

	t.Run("event_type_mapping", func(t *testing.T) {
		wantTypes := []string{
			"connection",   // connection
			"auth.attempt", // login (reject)
			"auth.attempt", // login (accept)
			"file.access",  // download
			"connection",   // connection (mysql)
			"auth.attempt", // login (login action)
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
			"medium", // login (reject)
			"medium", // login (accept)
			"high",   // download
			"info",   // connection
			"medium", // login
		}
		for i, want := range wantSeverities {
			if events[i].Severity != want {
				t.Errorf("event %d: Severity = %q, want %q", i, events[i].Severity, want)
			}
		}
	})

	t.Run("connection_data", func(t *testing.T) {
		ev := events[0]
		if ev.Data["protocol"] != "smb" {
			t.Errorf("protocol = %v, want %q", ev.Data["protocol"], "smb")
		}
		if ev.Data["transport"] != "tcp" {
			t.Errorf("transport = %v, want %q", ev.Data["transport"], "tcp")
		}
		if ev.SourceIP != "192.168.1.200" {
			t.Errorf("SourceIP = %q, want %q", ev.SourceIP, "192.168.1.200")
		}
		if ev.SourcePort != 54321 {
			t.Errorf("SourcePort = %d, want %d", ev.SourcePort, 54321)
		}
	})

	t.Run("login_reject_data", func(t *testing.T) {
		ev := events[1]
		if ev.Data["accepted"] != false {
			t.Errorf("accepted = %v, want false", ev.Data["accepted"])
		}
		if ev.Data["username"] != "admin" {
			t.Errorf("username = %v, want %q", ev.Data["username"], "admin")
		}
		if ev.Data["password"] != "Password1" {
			t.Errorf("password = %v, want %q", ev.Data["password"], "Password1")
		}
		if ev.Data["protocol"] != "smb" {
			t.Errorf("protocol = %v, want %q", ev.Data["protocol"], "smb")
		}
	})

	t.Run("login_accept_data", func(t *testing.T) {
		ev := events[2]
		if ev.Data["accepted"] != true {
			t.Errorf("accepted = %v, want true", ev.Data["accepted"])
		}
	})

	t.Run("login_action_login_accepted", func(t *testing.T) {
		// Dionaea action "login" maps to accepted=true
		ev := events[5]
		if ev.Data["accepted"] != true {
			t.Errorf("accepted = %v, want true for action=login", ev.Data["accepted"])
		}
	})

	t.Run("download_data", func(t *testing.T) {
		ev := events[3]
		if ev.Data["access_type"] != "download" {
			t.Errorf("access_type = %v, want %q", ev.Data["access_type"], "download")
		}
		if ev.Data["url"] != "tftp://192.168.1.200/malware.exe" {
			t.Errorf("url = %v, want %q", ev.Data["url"], "tftp://192.168.1.200/malware.exe")
		}
		if ev.Data["md5"] != "d41d8cd98f00b204e9800998ecf8427e" {
			t.Errorf("md5 = %v, unexpected", ev.Data["md5"])
		}
		if ev.Data["sha512"] != "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" {
			t.Errorf("sha512 = %v, unexpected", ev.Data["sha512"])
		}
	})

	t.Run("protocol_mapping", func(t *testing.T) {
		// First connection uses smbd, should be mapped to "smb"
		if events[0].Data["protocol"] != "smb" {
			t.Errorf("event 0: protocol = %v, want %q", events[0].Data["protocol"], "smb")
		}
		// Fifth event (index 4) uses mysqld, should be mapped to "mysql"
		if events[4].Data["protocol"] != "mysql" {
			t.Errorf("event 4: protocol = %v, want %q", events[4].Data["protocol"], "mysql")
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

	t.Run("session_ids_use_connection_number", func(t *testing.T) {
		// First 4 events share connection 12345
		for i := 0; i < 4; i++ {
			if events[i].SessionID != "dionaea-12345" {
				t.Errorf("event %d: SessionID = %q, want %q", i, events[i].SessionID, "dionaea-12345")
			}
		}
		// Last 2 events use connection 12346
		for i := 4; i < 6; i++ {
			if events[i].SessionID != "dionaea-12346" {
				t.Errorf("event %d: SessionID = %q, want %q", i, events[i].SessionID, "dionaea-12346")
			}
		}
	})
}

// TestDionaeaE2E_StartContextCancellation verifies that Start() respects
// context cancellation and returns the expected error.
func TestDionaeaE2E_StartContextCancellation(t *testing.T) {
	dir := t.TempDir()
	logPath := dir + "/dionaea.json"

	f, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create temp log: %v", err)
	}
	f.Close()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath}, adapter.Config{
		DecoyName:     "e2e-smb-01",
		DecoyTier:     2,
		SessionPrefix: "dionaea",
	}, logger)

	if err := a.HealthCheck(context.Background()); err != nil {
		t.Fatalf("HealthCheck failed: %v", err)
	}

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

// TestDionaeaE2E_JSONRoundTrip verifies JSON serialization round-trips.
func TestDionaeaE2E_JSONRoundTrip(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "roundtrip-test",
		DecoyTier:     1,
		SessionPrefix: "dionaea",
	}, logger)

	for i, line := range dionaeaLogLines {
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
			t.Errorf("line %d: round-trip EventType mismatch: %q vs %q", i, restored.EventType, ev.EventType)
		}
	}
}
