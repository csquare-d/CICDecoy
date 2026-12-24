package heralding

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/checkpoint"
	"github.com/cicdecoy/adapters/pkg/schema"
)

func newTestAdapter() *HeraldingAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-herald-01",
		DecoyTier:     2,
		SessionPrefix: "heralding",
	}, logger)
}

func TestTranslate_SSHAuth(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00.000000","auth_id":"abc-123","session_id":"def-456","source_ip":"192.168.1.100","source_port":45678,"destination_ip":"10.0.0.5","destination_port":22,"protocol":"ssh","username":"root","password":"toor"}`

	event, err := a.translate([]byte(raw))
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
	if event.SourceIP != "192.168.1.100" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "192.168.1.100")
	}
	if event.SourcePort != 45678 {
		t.Errorf("SourcePort = %d, want %d", event.SourcePort, 45678)
	}
	if event.SessionID != "heralding-def-456" {
		t.Errorf("SessionID = %q, want %q", event.SessionID, "heralding-def-456")
	}
	if event.Source.Decoy != "test-herald-01" {
		t.Errorf("Source.Decoy = %q, want %q", event.Source.Decoy, "test-herald-01")
	}
	if event.Source.Tier != 2 {
		t.Errorf("Source.Tier = %d, want %d", event.Source.Tier, 2)
	}
	if event.Adapter.OriginalEventID != "abc-123" {
		t.Errorf("Adapter.OriginalEventID = %q, want %q", event.Adapter.OriginalEventID, "abc-123")
	}
	if event.Data["username"] != "root" {
		t.Errorf("Data[username] = %v, want %q", event.Data["username"], "root")
	}
	if event.Data["password"] != "toor" {
		t.Errorf("Data[password] = %v, want %q", event.Data["password"], "toor")
	}
	if event.Data["protocol"] != "ssh" {
		t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], "ssh")
	}
	if event.Timestamp.Year() != 2026 {
		t.Errorf("Timestamp year = %d, want 2026", event.Timestamp.Year())
	}
}

func TestTranslate_AllProtocols(t *testing.T) {
	a := newTestAdapter()

	protocols := []string{"ssh", "ftp", "telnet", "http", "https", "pop3", "imap", "smtp", "postgresql", "mysql", "mssql", "vnc", "socks5"}

	for _, proto := range protocols {
		t.Run(proto, func(t *testing.T) {
			he := heraldingEvent{
				Timestamp:     "2026-01-15T10:30:00.000000",
				AuthID:        "auth-" + proto,
				SessionID:     "sess-" + proto,
				SourceIP:      "10.0.0.1",
				SourcePort:    40000,
				DestinationIP: "10.0.0.5",
				DestPort:      22,
				Protocol:      proto,
				Username:      "user",
				Password:      "pass",
			}
			raw, _ := json.Marshal(he)
			event, err := a.translate(raw)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if event == nil {
				t.Fatal("expected event, got nil")
			}
			if event.EventType != "auth.attempt" {
				t.Errorf("EventType = %q, want %q", event.EventType, "auth.attempt")
			}
			if event.Data["protocol"] != proto {
				t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], proto)
			}
			if event.Adapter.Name != "heralding" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "heralding")
			}
		})
	}
}

func TestTranslate_TimestampParsing(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name      string
		timestamp string
		wantYear  int
	}{
		{"no_timezone", "2026-06-15T10:30:00.123456", 2026},
		{"with_z", "2025-01-01T00:00:00.000000Z", 2025},
		{"invalid", "not-a-timestamp", 0},
		{"empty", "", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			he := heraldingEvent{
				Timestamp: tt.timestamp,
				AuthID:    "a1",
				SessionID: "s1",
				Protocol:  "ssh",
			}
			raw, _ := json.Marshal(he)
			event, err := a.translate(raw)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantYear > 0 && event.Timestamp.Year() != tt.wantYear {
				t.Errorf("Timestamp.Year = %d, want %d", event.Timestamp.Year(), tt.wantYear)
			}
		})
	}
}

func TestTranslate_PasswordHash(t *testing.T) {
	a := newTestAdapter()

	he := heraldingEvent{
		Timestamp: "2026-01-15T10:30:00.000000",
		AuthID:    "a1",
		SessionID: "s1",
		Protocol:  "ssh",
		Username:  "root",
		Password:  "secretpass",
	}
	raw, _ := json.Marshal(he)
	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	pwHash, ok := event.Data["password_hash"]
	if !ok {
		t.Fatal("password_hash missing")
	}
	hashStr, ok := pwHash.(string)
	if !ok || hashStr == "" {
		t.Fatal("password_hash should be a non-empty string")
	}
	if len(hashStr) != 64 {
		t.Errorf("password_hash length = %d, want 64", len(hashStr))
	}

	hash2 := hashPassword("secretpass")
	if hashStr != hash2 {
		t.Error("password hash mismatch")
	}

	if got := hashPassword(""); got != "" {
		t.Errorf("hashPassword(\"\") = %q, want empty", got)
	}
}

func TestTranslate_MalformedJSON(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name  string
		input string
	}{
		{"empty_string", ""},
		{"not_json", "this is not json"},
		{"partial_json", `{"timestamp": "2026`},
		{"array", `[1, 2, 3]`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := a.translate([]byte(tt.input))
			if err == nil {
				t.Error("expected error for malformed input")
			}
		})
	}
}

func TestTranslate_NATSSubject(t *testing.T) {
	a := newTestAdapter()

	he := heraldingEvent{
		Timestamp: "2026-01-15T10:30:00.000000",
		AuthID:    "a1",
		SessionID: "s1",
		Protocol:  "ssh",
		Username:  "root",
		Password:  "pw",
	}
	raw, _ := json.Marshal(he)
	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "cicdecoy.decoy.events.test-herald-01.auth.attempt"
	if got := event.NATSSubject(); got != want {
		t.Errorf("NATSSubject() = %q, want %q", got, want)
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "heralding" {
		t.Errorf("Name() = %q, want %q", a.Name(), "heralding")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/heralding/log_auth.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/heralding/log_auth.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	if a.common.SessionPrefix != "heralding" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "heralding")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/path/log_auth.json"}, adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	err := a.HealthCheck(context.Background())
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestStart_CheckpointWriteAndResume(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "log_auth.json")
	cpPath := filepath.Join(dir, "heralding.ckpt")

	line1 := `{"timestamp":"2026-01-15T10:30:00.000000","auth_id":"a1","session_id":"s1","source_ip":"10.0.0.1","source_port":40000,"destination_ip":"10.0.0.5","destination_port":22,"protocol":"ssh","username":"root","password":"pw1"}` + "\n"
	line2 := `{"timestamp":"2026-01-15T10:31:00.000000","auth_id":"a2","session_id":"s2","source_ip":"10.0.0.2","source_port":40001,"destination_ip":"10.0.0.5","destination_port":21,"protocol":"ftp","username":"anonymous","password":""}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "heralding",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)

	done := make(chan struct{})
	go func() {
		_ = a.Start(ctx, events)
		close(done)
	}()

	var received []schema.Event
	timeout := time.After(2 * time.Second)
	for i := 0; i < 2; i++ {
		select {
		case e := <-events:
			received = append(received, e)
		case <-timeout:
			t.Fatalf("timed out, got %d events", len(received))
		}
	}
	cancel()
	<-done

	if len(received) != 2 {
		t.Fatalf("got %d events, want 2", len(received))
	}

	offset, ok, err := checkpoint.Read(cpPath)
	if err != nil {
		t.Fatalf("read checkpoint: %v", err)
	}
	if !ok {
		t.Fatal("expected checkpoint to exist")
	}
	if offset <= 0 {
		t.Errorf("checkpoint offset = %d, want > 0", offset)
	}

	line3 := `{"timestamp":"2026-01-15T10:32:00.000000","auth_id":"a3","session_id":"s3","source_ip":"10.0.0.3","source_port":40002,"destination_ip":"10.0.0.5","destination_port":23,"protocol":"telnet","username":"admin","password":"admin"}` + "\n"
	f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0644)
	f.WriteString(line3)
	f.Close()

	a2 := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       false,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "heralding",
	}, logger)

	events2 := make(chan schema.Event, 10)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)

	done2 := make(chan struct{})
	go func() {
		_ = a2.Start(ctx2, events2)
		close(done2)
	}()

	select {
	case e := <-events2:
		if e.Data["protocol"] != "telnet" {
			t.Errorf("resumed event protocol = %v, want %q", e.Data["protocol"], "telnet")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resumed event")
	}
	cancel2()
	<-done2
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "log_auth.json")

	line := `{"timestamp":"2026-01-15T10:30:00.000000","auth_id":"a1","session_id":"s1","source_ip":"10.0.0.1","source_port":40000,"destination_ip":"10.0.0.5","destination_port":22,"protocol":"ssh","username":"root","password":"pw"}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "heralding",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	select {
	case e := <-events:
		if e.EventType != "auth.attempt" {
			t.Errorf("EventType = %q, want %q", e.EventType, "auth.attempt")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out")
	}
}

func TestStart_E2E_RealisticLogLines(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "log_auth.json")

	lines := []string{
		`{"timestamp":"2026-01-15T08:00:00.000000","auth_id":"a1","session_id":"s1","source_ip":"203.0.113.10","source_port":50000,"destination_ip":"10.0.0.5","destination_port":22,"protocol":"ssh","username":"root","password":"123456"}`,
		`{"timestamp":"2026-01-15T08:00:01.000000","auth_id":"a2","session_id":"s2","source_ip":"203.0.113.10","source_port":50001,"destination_ip":"10.0.0.5","destination_port":22,"protocol":"ssh","username":"root","password":"password"}`,
		`{"timestamp":"2026-01-15T08:01:00.000000","auth_id":"a3","session_id":"s3","source_ip":"198.51.100.20","source_port":51000,"destination_ip":"10.0.0.5","destination_port":21,"protocol":"ftp","username":"anonymous","password":""}`,
		`{"timestamp":"2026-01-15T08:02:00.000000","auth_id":"a4","session_id":"s4","source_ip":"10.10.10.50","source_port":52000,"destination_ip":"10.0.0.5","destination_port":23,"protocol":"telnet","username":"admin","password":"admin"}`,
		`{"timestamp":"2026-01-15T08:03:00.000000","auth_id":"a5","session_id":"s5","source_ip":"203.0.113.75","source_port":53000,"destination_ip":"10.0.0.5","destination_port":5432,"protocol":"postgresql","username":"postgres","password":"postgres"}`,
		`{"timestamp":"2026-01-15T08:04:00.000000","auth_id":"a6","session_id":"s6","source_ip":"185.220.101.1","source_port":54000,"destination_ip":"10.0.0.5","destination_port":1080,"protocol":"socks5","username":"proxy","password":"proxy123"}`,
	}

	var content string
	for _, l := range lines {
		content += l + "\n"
	}
	os.WriteFile(logPath, []byte(content), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "prod-herald",
		DecoyTier:     3,
		SessionPrefix: "heralding",
	}, logger)

	events := make(chan schema.Event, 20)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	expectedProtocols := []string{"ssh", "ssh", "ftp", "telnet", "postgresql", "socks5"}

	var received []schema.Event
	for i := 0; i < len(expectedProtocols); i++ {
		select {
		case e := <-events:
			received = append(received, e)
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out after %d events, want %d", len(received), len(expectedProtocols))
		}
	}

	for i, wantProto := range expectedProtocols {
		if received[i].EventType != "auth.attempt" {
			t.Errorf("event[%d].EventType = %q, want %q", i, received[i].EventType, "auth.attempt")
		}
		if received[i].Data["protocol"] != wantProto {
			t.Errorf("event[%d].Data[protocol] = %v, want %q", i, received[i].Data["protocol"], wantProto)
		}
		if received[i].Source.Decoy != "prod-herald" {
			t.Errorf("event[%d].Source.Decoy = %q, want %q", i, received[i].Source.Decoy, "prod-herald")
		}
		if received[i].Adapter.Name != "heralding" {
			t.Errorf("event[%d].Adapter.Name = %q, want %q", i, received[i].Adapter.Name, "heralding")
		}
	}
}

func TestMetrics_Counting(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "log_auth.json")

	line := `{"timestamp":"2026-01-15T10:30:00.000000","auth_id":"a1","session_id":"s1","source_ip":"10.0.0.1","source_port":40000,"destination_ip":"10.0.0.5","destination_port":22,"protocol":"ssh","username":"root","password":"pw"}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "heralding",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	select {
	case <-events:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out")
	}

	time.Sleep(200 * time.Millisecond)
	cancel()

	emitted, _, errors, lastEvent := a.Metrics()
	if emitted != 1 {
		t.Errorf("eventsEmitted = %d, want 1", emitted)
	}
	if errors != 0 {
		t.Errorf("errors = %d, want 0", errors)
	}
	if lastEvent.IsZero() {
		t.Error("lastEventTime should be set")
	}
}
