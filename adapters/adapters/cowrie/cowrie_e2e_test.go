package cowrie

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

// uuidRE matches a UUID v4 string (hex-and-hyphens, 8-4-4-4-12).
var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// cowrieLogLines contains realistic Cowrie JSON log entries covering
// the main event types the adapter translates.
var cowrieLogLines = []string{
	`{"eventid":"cowrie.session.connect","src_ip":"192.168.1.100","src_port":45678,"dst_ip":"10.0.0.5","dst_port":2222,"session":"a1b2c3d4","sensor":"honeypot-01","timestamp":"2026-01-15T10:30:00.123456Z","message":"New connection: 192.168.1.100:45678 (10.0.0.5:2222) [session: a1b2c3d4]"}`,
	`{"eventid":"cowrie.client.version","src_ip":"192.168.1.100","src_port":45678,"session":"a1b2c3d4","version":"SSH-2.0-OpenSSH_8.9p1","hassh":"abc123def456","timestamp":"2026-01-15T10:30:00.234567Z"}`,
	`{"eventid":"cowrie.login.failed","src_ip":"192.168.1.100","src_port":45678,"session":"a1b2c3d4","username":"root","password":"admin123","timestamp":"2026-01-15T10:30:01.345678Z"}`,
	`{"eventid":"cowrie.login.success","src_ip":"192.168.1.100","src_port":45678,"session":"a1b2c3d4","username":"root","password":"toor","timestamp":"2026-01-15T10:30:05.456789Z"}`,
	`{"eventid":"cowrie.command.input","src_ip":"192.168.1.100","src_port":45678,"session":"a1b2c3d4","input":"whoami","timestamp":"2026-01-15T10:30:10.567890Z"}`,
	`{"eventid":"cowrie.command.input","src_ip":"192.168.1.100","src_port":45678,"session":"a1b2c3d4","input":"cat /etc/shadow","timestamp":"2026-01-15T10:30:15.678901Z"}`,
	`{"eventid":"cowrie.session.file_download","src_ip":"192.168.1.100","src_port":45678,"session":"a1b2c3d4","url":"http://evil.com/backdoor.sh","destfile":"/tmp/backdoor.sh","shasum":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","timestamp":"2026-01-15T10:30:20.789012Z"}`,
	`{"eventid":"cowrie.session.file_upload","src_ip":"192.168.1.100","src_port":45678,"session":"a1b2c3d4","outfile":"/tmp/payload.bin","shasum":"deadbeef01234567","timestamp":"2026-01-15T10:30:25.890123Z"}`,
	`{"eventid":"cowrie.session.closed","src_ip":"192.168.1.100","src_port":45678,"session":"a1b2c3d4","message":"Connection lost","timestamp":"2026-01-15T10:31:00.890123Z"}`,
}

// TestCowrieE2E_TranslatePipeline exercises the full adapter translation
// pipeline by feeding realistic Cowrie JSON lines through translate() and
// validating every emitted event against the CI/CDecoy contract.
func TestCowrieE2E_TranslatePipeline(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "bastion-dmz-01",
		DecoyTier:     3,
		SessionPrefix: "cowrie",
	}, logger)

	var events []schema.Event
	for i, line := range cowrieLogLines {
		ev, err := a.translate([]byte(line))
		if err != nil {
			t.Fatalf("line %d: translate error: %v", i, err)
		}
		if ev == nil {
			t.Fatalf("line %d: expected event, got nil", i)
		}
		events = append(events, *ev)
	}

	// We expect one event per input line.
	if len(events) != len(cowrieLogLines) {
		t.Fatalf("got %d events, want %d", len(events), len(cowrieLogLines))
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
		t.Run(cowrieLogLines[i][:40], func(t *testing.T) {
			t.Helper()

			// EventID must be a valid UUID
			if !uuidRE.MatchString(ev.EventID) {
				t.Errorf("event %d: EventID %q is not a valid UUID", i, ev.EventID)
			}
			// Timestamp must be non-zero
			if ev.Timestamp.IsZero() {
				t.Errorf("event %d: Timestamp is zero", i)
			}
			// Version
			if ev.Version != "1.0" {
				t.Errorf("event %d: Version = %q, want %q", i, ev.Version, "1.0")
			}
			// Source
			if ev.Source.Decoy != "bastion-dmz-01" {
				t.Errorf("event %d: Source.Decoy = %q, want %q", i, ev.Source.Decoy, "bastion-dmz-01")
			}
			if ev.Source.Tier != 3 {
				t.Errorf("event %d: Source.Tier = %d, want %d", i, ev.Source.Tier, 3)
			}
			// SessionID must start with the adapter prefix
			if !strings.HasPrefix(ev.SessionID, "cowrie-") {
				t.Errorf("event %d: SessionID %q does not start with %q", i, ev.SessionID, "cowrie-")
			}
			// SourceIP
			if ev.SourceIP != "192.168.1.100" {
				t.Errorf("event %d: SourceIP = %q, want %q", i, ev.SourceIP, "192.168.1.100")
			}
			// EventType must be valid
			if !validEventTypes[ev.EventType] {
				t.Errorf("event %d: EventType %q is not valid", i, ev.EventType)
			}
			// Severity must be valid
			if !validSeverities[ev.Severity] {
				t.Errorf("event %d: Severity %q is not valid", i, ev.Severity)
			}
			// Data must not be nil
			if ev.Data == nil {
				t.Errorf("event %d: Data is nil", i)
			}
			// ContentHash must NOT be set (publisher's job, not adapter's)
			if ev.ContentHash != "" {
				t.Errorf("event %d: ContentHash should be empty, got %q", i, ev.ContentHash)
			}
			// Adapter metadata
			if ev.Adapter.Name != "cowrie" {
				t.Errorf("event %d: Adapter.Name = %q, want %q", i, ev.Adapter.Name, "cowrie")
			}
		})
	}

	// -- Verify event-specific translations --------------------------------

	t.Run("event_type_mapping", func(t *testing.T) {
		wantTypes := []string{
			"connection",     // session.connect
			"connection",     // client.version
			"auth.attempt",   // login.failed
			"auth.attempt",   // login.success
			"command.exec",   // command.input (whoami)
			"command.exec",   // command.input (cat /etc/shadow)
			"file.access",    // file_download
			"file.access",    // file_upload
			"session.closed", // session.closed
		}
		for i, want := range wantTypes {
			if events[i].EventType != want {
				t.Errorf("event %d: EventType = %q, want %q", i, events[i].EventType, want)
			}
		}
	})

	t.Run("severity_classification", func(t *testing.T) {
		wantSeverities := []string{
			"info",   // session.connect
			"info",   // client.version
			"info",   // login.failed
			"medium", // login.success
			"medium", // whoami (recon indicator)
			"high",   // cat /etc/shadow (post-exploitation indicator)
			"high",   // file_download
			"high",   // file_upload
			"info",   // session.closed
		}
		for i, want := range wantSeverities {
			if events[i].Severity != want {
				t.Errorf("event %d: Severity = %q, want %q", i, events[i].Severity, want)
			}
		}
	})

	t.Run("login_success_data", func(t *testing.T) {
		ev := events[3] // cowrie.login.success
		if ev.Data["accepted"] != true {
			t.Errorf("accepted = %v, want true", ev.Data["accepted"])
		}
		if ev.Data["username"] != "root" {
			t.Errorf("username = %v, want %q", ev.Data["username"], "root")
		}
		if ev.Data["password"] != "toor" {
			t.Errorf("password = %v, want %q", ev.Data["password"], "toor")
		}
		if ev.Data["method"] != "password" {
			t.Errorf("method = %v, want %q", ev.Data["method"], "password")
		}
	})

	t.Run("login_failed_data", func(t *testing.T) {
		ev := events[2] // cowrie.login.failed
		if ev.Data["accepted"] != false {
			t.Errorf("accepted = %v, want false", ev.Data["accepted"])
		}
		if ev.Data["username"] != "root" {
			t.Errorf("username = %v, want %q", ev.Data["username"], "root")
		}
	})

	t.Run("command_whoami_data", func(t *testing.T) {
		ev := events[4]
		if ev.Data["command"] != "whoami" {
			t.Errorf("command = %v, want %q", ev.Data["command"], "whoami")
		}
	})

	t.Run("command_shadow_severity", func(t *testing.T) {
		ev := events[5]
		if ev.Data["command"] != "cat /etc/shadow" {
			t.Errorf("command = %v, want %q", ev.Data["command"], "cat /etc/shadow")
		}
		if ev.Severity != "high" {
			t.Errorf("Severity = %q, want %q for /etc/shadow access", ev.Severity, "high")
		}
	})

	t.Run("file_download_data", func(t *testing.T) {
		ev := events[6]
		if ev.Data["access_type"] != "download" {
			t.Errorf("access_type = %v, want %q", ev.Data["access_type"], "download")
		}
		if ev.Data["url"] != "http://evil.com/backdoor.sh" {
			t.Errorf("url = %v, want %q", ev.Data["url"], "http://evil.com/backdoor.sh")
		}
		if ev.Data["sha256"] != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
			t.Errorf("sha256 = %v, unexpected", ev.Data["sha256"])
		}
	})

	t.Run("file_upload_data", func(t *testing.T) {
		ev := events[7]
		if ev.Data["access_type"] != "upload" {
			t.Errorf("access_type = %v, want %q", ev.Data["access_type"], "upload")
		}
	})

	t.Run("client_version_data", func(t *testing.T) {
		ev := events[1]
		if ev.Data["ssh_client_version"] != "SSH-2.0-OpenSSH_8.9p1" {
			t.Errorf("ssh_client_version = %v, want %q", ev.Data["ssh_client_version"], "SSH-2.0-OpenSSH_8.9p1")
		}
		if ev.Data["hassh"] != "abc123def456" {
			t.Errorf("hassh = %v, want %q", ev.Data["hassh"], "abc123def456")
		}
	})

	t.Run("session_closed_data", func(t *testing.T) {
		ev := events[8]
		if ev.Data["message"] != "Connection lost" {
			t.Errorf("message = %v, want %q", ev.Data["message"], "Connection lost")
		}
	})

	t.Run("timestamps_parsed_correctly", func(t *testing.T) {
		// All events have timestamps from 2026-01-15
		for i, ev := range events {
			if ev.Timestamp.Year() != 2026 {
				t.Errorf("event %d: Timestamp.Year = %d, want 2026", i, ev.Timestamp.Year())
			}
			if ev.Timestamp.Month() != time.January {
				t.Errorf("event %d: Timestamp.Month = %v, want January", i, ev.Timestamp.Month())
			}
		}
	})
}

// TestCowrieE2E_StartContextCancellation verifies that Start() respects
// context cancellation and returns the expected error.
func TestCowrieE2E_StartContextCancellation(t *testing.T) {
	dir := t.TempDir()
	logPath := dir + "/cowrie.json"

	// Create the file so Start can open it.
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create temp log: %v", err)
	}
	f.Close()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: logPath}, adapter.Config{
		DecoyName:     "e2e-bastion",
		DecoyTier:     2,
		SessionPrefix: "cowrie",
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

	// Let the adapter run briefly then cancel.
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

// TestCowrieE2E_JSONRoundTrip verifies that every translated event
// serializes to valid JSON and can be deserialized back.
func TestCowrieE2E_JSONRoundTrip(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "roundtrip-test",
		DecoyTier:     1,
		SessionPrefix: "cowrie",
	}, logger)

	for i, line := range cowrieLogLines {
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

		// Verify the JSON can round-trip back to a schema.Event.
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
