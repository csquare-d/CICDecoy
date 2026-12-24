package mailoney

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/schema"
)

func newTestAdapter() *MailoneyAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-smtp-01",
		DecoyTier:     2,
		SessionPrefix: "mailoney",
	}, logger)
}

func TestTranslate_HELO(t *testing.T) {
	a := newTestAdapter()

	event, err := a.translate("2026-01-15 10:30:00 - 192.168.1.100:45678 - HELO evil.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "connection" {
		t.Errorf("EventType = %q, want %q", event.EventType, "connection")
	}
	if event.Severity != "info" {
		t.Errorf("Severity = %q, want %q", event.Severity, "info")
	}
	if event.SourceIP != "192.168.1.100" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "192.168.1.100")
	}
	if event.SourcePort != 45678 {
		t.Errorf("SourcePort = %d, want %d", event.SourcePort, 45678)
	}
	if event.Data["hostname"] != "evil.com" {
		t.Errorf("Data[hostname] = %v, want %q", event.Data["hostname"], "evil.com")
	}
	if event.Data["protocol"] != "smtp" {
		t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], "smtp")
	}
}

func TestTranslate_EHLO(t *testing.T) {
	a := newTestAdapter()

	event, err := a.translate("2026-01-15 10:30:00 - 192.168.1.100:45678 - EHLO mail.evil.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "connection" {
		t.Errorf("EventType = %q, want %q", event.EventType, "connection")
	}
	if event.Data["hostname"] != "mail.evil.com" {
		t.Errorf("Data[hostname] = %v, want %q", event.Data["hostname"], "mail.evil.com")
	}
}

func TestTranslate_MailFrom(t *testing.T) {
	a := newTestAdapter()

	event, err := a.translate("2026-01-15 10:30:01 - 192.168.1.100:45678 - MAIL FROM:<attacker@evil.com>")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "command.exec" {
		t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
	}
	if event.Severity != "info" {
		t.Errorf("Severity = %q, want %q", event.Severity, "info")
	}
	if event.Data["sender"] != "attacker@evil.com" {
		t.Errorf("Data[sender] = %v, want %q", event.Data["sender"], "attacker@evil.com")
	}
	if event.Data["smtp_command"] != "MAIL FROM" {
		t.Errorf("Data[smtp_command] = %v, want %q", event.Data["smtp_command"], "MAIL FROM")
	}
}

func TestTranslate_RcptTo(t *testing.T) {
	a := newTestAdapter()

	event, err := a.translate("2026-01-15 10:30:02 - 192.168.1.100:45678 - RCPT TO:<admin@target.com>")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "command.exec" {
		t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
	}
	if event.Data["recipient"] != "admin@target.com" {
		t.Errorf("Data[recipient] = %v, want %q", event.Data["recipient"], "admin@target.com")
	}
}

func TestTranslate_AUTH(t *testing.T) {
	a := newTestAdapter()

	event, err := a.translate("2026-01-15 10:30:05 - 192.168.1.100:45678 - AUTH LOGIN dXNlcm5hbWU=")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "auth.attempt" {
		t.Errorf("EventType = %q, want %q", event.EventType, "auth.attempt")
	}
	if event.Severity != "medium" {
		t.Errorf("Severity = %q, want %q", event.Severity, "medium")
	}
	if event.Data["auth_method"] != "LOGIN" {
		t.Errorf("Data[auth_method] = %v, want %q", event.Data["auth_method"], "LOGIN")
	}
	if event.Data["credential"] != "username" {
		t.Errorf("Data[credential] = %v, want %q", event.Data["credential"], "username")
	}
}

func TestTranslate_DATA(t *testing.T) {
	a := newTestAdapter()

	event, err := a.translate("2026-01-15 10:30:03 - 192.168.1.100:45678 - DATA")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "command.exec" {
		t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
	}
	if event.Severity != "medium" {
		t.Errorf("Severity = %q, want %q", event.Severity, "medium")
	}
	if event.Data["smtp_command"] != "DATA" {
		t.Errorf("Data[smtp_command] = %v, want %q", event.Data["smtp_command"], "DATA")
	}
}

func TestTranslate_UnknownCommand(t *testing.T) {
	a := newTestAdapter()

	event, err := a.translate("2026-01-15 10:30:00 - 192.168.1.100:45678 - QUIT")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event != nil {
		t.Fatalf("expected nil event for QUIT, got %+v", event)
	}
}

func TestTranslate_MalformedLine(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name  string
		input string
	}{
		{"empty_string", ""},
		{"no_separator", "this is not a valid line"},
		{"missing_port", "2026-01-15 10:30:00 - 192.168.1.100 - HELO evil.com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := a.translate(tt.input)
			if err == nil {
				t.Error("expected error for malformed input")
			}
		})
	}
}

func TestTranslate_TimestampParsing(t *testing.T) {
	a := newTestAdapter()

	event, err := a.translate("2026-01-15 10:30:00 - 192.168.1.100:45678 - HELO evil.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if event.Timestamp.Year() != 2026 {
		t.Errorf("Timestamp.Year = %d, want 2026", event.Timestamp.Year())
	}
	if event.Timestamp.Month() != time.January {
		t.Errorf("Timestamp.Month = %v, want January", event.Timestamp.Month())
	}
	if event.Timestamp.Day() != 15 {
		t.Errorf("Timestamp.Day = %d, want 15", event.Timestamp.Day())
	}
	if event.Timestamp.Hour() != 10 {
		t.Errorf("Timestamp.Hour = %d, want 10", event.Timestamp.Hour())
	}
	if event.Timestamp.Minute() != 30 {
		t.Errorf("Timestamp.Minute = %d, want 30", event.Timestamp.Minute())
	}
}

func TestTranslate_SessionID(t *testing.T) {
	a := newTestAdapter()

	event, err := a.translate("2026-01-15 10:30:00 - 192.168.1.100:45678 - HELO evil.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if event.SessionID != "mailoney-192.168.1.100-45678" {
		t.Errorf("SessionID = %q, want %q", event.SessionID, "mailoney-192.168.1.100-45678")
	}
}

func TestTranslate_AUTH_InvalidBase64(t *testing.T) {
	a := newTestAdapter()

	event, err := a.translate("2026-01-15 10:30:05 - 192.168.1.100:45678 - AUTH PLAIN not-valid-base64!!!")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.Data["credential"] != "not-valid-base64!!!" {
		t.Errorf("Data[credential] = %v, want raw value for invalid base64", event.Data["credential"])
	}
}

func TestExtractEmailAddress(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"angle_brackets", "<user@example.com>", "user@example.com"},
		{"no_brackets", "user@example.com", "user@example.com"},
		{"with_spaces", "  <user@example.com>  ", "user@example.com"},
		{"empty", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractEmailAddress(tt.input)
			if got != tt.want {
				t.Errorf("extractEmailAddress(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)

	if a.common.SessionPrefix != "mailoney" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "mailoney")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/mailoney/mailoney.log" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/mailoney/mailoney.log")
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "mailoney" {
		t.Errorf("Name() = %q, want %q", a.Name(), "mailoney")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/path/mailoney.log"}, adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)

	err := a.HealthCheck(context.Background())
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestTranslate_NATSSubject(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name        string
		input       string
		wantSubject string
	}{
		{
			"connection",
			"2026-01-15 10:30:00 - 192.168.1.100:45678 - HELO evil.com",
			"cicdecoy.decoy.events.test-smtp-01.connection",
		},
		{
			"command_exec",
			"2026-01-15 10:30:01 - 192.168.1.100:45678 - MAIL FROM:<attacker@evil.com>",
			"cicdecoy.decoy.events.test-smtp-01.command.exec",
		},
		{
			"auth_attempt",
			"2026-01-15 10:30:05 - 192.168.1.100:45678 - AUTH LOGIN dXNlcm5hbWU=",
			"cicdecoy.decoy.events.test-smtp-01.auth.attempt",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := a.translate(tt.input)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if event == nil {
				t.Fatal("expected event, got nil")
			}
			got := event.NATSSubject()
			if got != tt.wantSubject {
				t.Errorf("NATSSubject() = %q, want %q", got, tt.wantSubject)
			}
		})
	}
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := dir + "/mailoney.log"

	line := "2026-01-15 10:30:00 - 192.168.1.100:45678 - HELO evil.com\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "mailoney",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	select {
	case e := <-events:
		if e.EventType != "connection" {
			t.Errorf("EventType = %q, want %q", e.EventType, "connection")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out: backfill mode did not read existing events")
	}
}
