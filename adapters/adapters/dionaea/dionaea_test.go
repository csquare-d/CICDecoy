package dionaea

import (
	"context"
	"encoding/json"
	"fmt"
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

func newTestAdapter() *DionaeaAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-smb-01",
		DecoyTier:     2,
		SessionPrefix: "dionaea",
	}, logger)
}

// ── translate tests ──────────────────────────────────────

func TestTranslate_Connection(t *testing.T) {
	a := newTestAdapter()

	raw := `{"type":"connection","timestamp":"2024-03-10 08:15:30","connection":42,"local_host":"192.168.1.50","local_port":445,"remote_host":"10.0.0.99","remote_port":55123,"protocol":"smbd","transport":"tcp"}`

	event, err := a.translate([]byte(raw))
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
	if event.SourceIP != "10.0.0.99" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "10.0.0.99")
	}
	if event.SourcePort != 55123 {
		t.Errorf("SourcePort = %d, want %d", event.SourcePort, 55123)
	}
	if event.SessionID != "dionaea-42" {
		t.Errorf("SessionID = %q, want %q", event.SessionID, "dionaea-42")
	}
	if event.Source.Decoy != "test-smb-01" {
		t.Errorf("Source.Decoy = %q, want %q", event.Source.Decoy, "test-smb-01")
	}
	if event.Source.Tier != 2 {
		t.Errorf("Source.Tier = %d, want %d", event.Source.Tier, 2)
	}
	if event.Adapter.OriginalEventID != "dionaea-conn-42" {
		t.Errorf("Adapter.OriginalEventID = %q, want %q", event.Adapter.OriginalEventID, "dionaea-conn-42")
	}
	if event.Data["protocol"] != "smb" {
		t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], "smb")
	}
	if event.Data["transport"] != "tcp" {
		t.Errorf("Data[transport] = %v, want %q", event.Data["transport"], "tcp")
	}
	if event.Timestamp.Year() != 2024 {
		t.Errorf("Timestamp year = %d, want 2024", event.Timestamp.Year())
	}
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        dionaeaEvent
		wantType     string
		wantSeverity string
		wantNil      bool
		checkData    map[string]any
	}{
		{
			name: "connection",
			input: dionaeaEvent{
				Type:       "connection",
				ConnID:     1,
				RemoteIP:   "10.0.0.1",
				RemotePort: 12345,
				LocalIP:    "192.168.1.1",
				LocalPort:  445,
				Protocol:   "smbd",
				Transport:  "tcp",
			},
			wantType:     "connection",
			wantSeverity: "info",
			checkData: map[string]any{
				"protocol":  "smb",
				"transport": "tcp",
			},
		},
		{
			name: "download",
			input: dionaeaEvent{
				Type:     "download",
				ConnID:   2,
				RemoteIP: "10.0.0.2",
				Protocol: "httpd",
				URL:      "http://evil.com/malware.exe",
				MD5:      "d41d8cd98f00b204e9800998ecf8427e",
				SHA512:   "cf83e1357eefb8bd",
			},
			wantType:     "file.access",
			wantSeverity: "high",
			checkData: map[string]any{
				"access_type": "download",
				"url":         "http://evil.com/malware.exe",
				"md5":         "d41d8cd98f00b204e9800998ecf8427e",
				"sha512":      "cf83e1357eefb8bd",
				"protocol":    "http",
			},
		},
		{
			name: "download_complete",
			input: dionaeaEvent{
				Type:     "download_complete",
				ConnID:   10,
				RemoteIP: "10.0.0.10",
				Protocol: "httpd",
				URL:      "http://evil.com/trojan.exe",
				MD5:      "abc123",
				SHA512:   "def456",
				FileSize: 102400,
				FileName: "trojan.exe",
			},
			wantType:     "file.access",
			wantSeverity: "critical",
			checkData: map[string]any{
				"access_type": "download_complete",
				"url":         "http://evil.com/trojan.exe",
				"md5":         "abc123",
				"sha512":      "def456",
				"file_size":   int64(102400),
				"file_name":   "trojan.exe",
				"protocol":    "http",
			},
		},
		{
			name: "login",
			input: dionaeaEvent{
				Type:       "login",
				ConnID:     3,
				RemoteIP:   "10.0.0.3",
				RemotePort: 54321,
				Protocol:   "mysqld",
				Username:   "root",
				Password:   "password123",
			},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
			checkData: map[string]any{
				"username": "root",
				"password": "password123",
				"method":   "password",
				"protocol": "mysql",
				"accepted": false,
			},
		},
		{
			name: "sip_command_invite",
			input: dionaeaEvent{
				Type:         "sip_command",
				ConnID:       20,
				RemoteIP:     "10.0.0.20",
				Protocol:     "SipSession",
				SIPMethod:    "INVITE",
				SIPCallID:    "call-123@10.0.0.20",
				SIPUserAgent: "friendly-scanner/1.0",
			},
			wantType:     "command.exec",
			wantSeverity: "high",
			checkData: map[string]any{
				"command":        "INVITE",
				"protocol":       "sip",
				"sip_call_id":    "call-123@10.0.0.20",
				"sip_user_agent": "friendly-scanner/1.0",
			},
		},
		{
			name: "sip_command_register",
			input: dionaeaEvent{
				Type:      "sip_command",
				ConnID:    21,
				RemoteIP:  "10.0.0.21",
				Protocol:  "SipSession",
				SIPMethod: "REGISTER",
			},
			wantType:     "command.exec",
			wantSeverity: "medium",
			checkData: map[string]any{
				"command":  "REGISTER",
				"protocol": "sip",
			},
		},
		{
			name: "sip_command_options",
			input: dionaeaEvent{
				Type:      "sip_command",
				ConnID:    22,
				RemoteIP:  "10.0.0.22",
				Protocol:  "SipSession",
				SIPMethod: "OPTIONS",
			},
			wantType:     "command.exec",
			wantSeverity: "info",
			checkData: map[string]any{
				"command":  "OPTIONS",
				"protocol": "sip",
			},
		},
		{
			name: "unknown_type_returns_nil",
			input: dionaeaEvent{
				Type:   "dcerpc_request",
				ConnID: 4,
			},
			wantNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := json.Marshal(tt.input)
			if err != nil {
				t.Fatalf("marshal input: %v", err)
			}

			event, err := a.translate(raw)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if tt.wantNil {
				if event != nil {
					t.Fatalf("expected nil event, got %+v", event)
				}
				return
			}

			if event == nil {
				t.Fatal("expected event, got nil")
			}
			if event.EventType != tt.wantType {
				t.Errorf("EventType = %q, want %q", event.EventType, tt.wantType)
			}
			if event.Severity != tt.wantSeverity {
				t.Errorf("Severity = %q, want %q", event.Severity, tt.wantSeverity)
			}
			if event.Adapter.Name != "dionaea" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "dionaea")
			}

			for k, want := range tt.checkData {
				got, ok := event.Data[k]
				if !ok {
					t.Errorf("Data[%q] missing", k)
					continue
				}
				if got != want {
					t.Errorf("Data[%q] = %v (%T), want %v (%T)", k, got, got, want, want)
				}
			}
		})
	}
}

// ── Password hash tests ─────────────────────────────────

func TestTranslate_LoginHasPasswordHash(t *testing.T) {
	a := newTestAdapter()
	raw, _ := json.Marshal(dionaeaEvent{
		Type:     "login",
		ConnID:   1,
		RemoteIP: "10.0.0.1",
		Username: "admin",
		Password: "secret",
		Protocol: "mysqld",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	pwHash, ok := event.Data["password_hash"]
	if !ok {
		t.Fatal("password_hash missing from login event data")
	}
	hashStr, ok := pwHash.(string)
	if !ok || hashStr == "" {
		t.Fatal("password_hash should be a non-empty string")
	}
	if len(hashStr) != 64 {
		t.Errorf("password_hash length = %d, want 64", len(hashStr))
	}
}

func TestHashPassword(t *testing.T) {
	h1 := hashPassword("test")
	h2 := hashPassword("test")
	if h1 != h2 {
		t.Error("same password produced different hashes")
	}
	if h1 == hashPassword("other") {
		t.Error("different passwords produced same hash")
	}
	if hashPassword("") != "" {
		t.Error("empty password should return empty string")
	}
}

// ── Edge cases ───────────────────────────────────────────

func TestTranslate_MalformedJSON(t *testing.T) {
	a := newTestAdapter()

	inputs := []struct {
		name  string
		input string
	}{
		{"empty", ""},
		{"not_json", "not json at all"},
		{"truncated", `{"type":"connection","connec`},
	}

	for _, tt := range inputs {
		t.Run(tt.name, func(t *testing.T) {
			_, err := a.translate([]byte(tt.input))
			if err == nil {
				t.Error("expected error for malformed input")
			}
		})
	}
}

func TestTranslate_MissingFields(t *testing.T) {
	a := newTestAdapter()

	// Minimal: only type field
	raw := `{"type":"connection","connection":0}`
	event, err := a.translate([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}
	if event.SourceIP != "" {
		t.Errorf("SourceIP = %q, want empty", event.SourceIP)
	}
	if event.SessionID != "dionaea-0" {
		t.Errorf("SessionID = %q, want %q", event.SessionID, "dionaea-0")
	}
}

func TestTranslate_TimestampParsing(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name      string
		timestamp string
		wantYear  int
	}{
		{"valid", "2024-06-15 10:30:00", 2024},
		{"invalid", "not-a-timestamp", 0},
		{"empty", "", 0},
		{"wrong_format", "2024-06-15T10:30:00Z", 0}, // Dionaea uses space-separated
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(dionaeaEvent{
				Type:      "connection",
				Timestamp: tt.timestamp,
				ConnID:    1,
			})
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

// ── Protocol mapping tests ───────────────────────────────

func TestMapDionaeaProtocol(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"smbd", "smb"},
		{"httpd", "http"},
		{"ftpd", "ftp"},
		{"mysqld", "mysql"},
		{"mssqld", "mssql"},
		{"SipSession", "sip"},
		{"pptp", "pptp"},
		{"upnp", "upnp"},
		{"epmapper", "epmapper"},
		{"memcache", "memcached"},
		{"mongod", "mongodb"},
		{"mqtt", "mqtt"},
		{"tftp", "tftp"},
		{"unknown_proto", "unknown_proto"},
		{"", ""},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := mapDionaeaProtocol(tt.input)
			if got != tt.expected {
				t.Errorf("mapDionaeaProtocol(%q) = %q, want %q", tt.input, got, tt.expected)
			}
		})
	}
}

// ── SIP severity tests ──────────────────────────────────

func TestClassifySIPSeverity(t *testing.T) {
	tests := []struct {
		method   string
		expected string
	}{
		{"INVITE", "high"},
		{"REGISTER", "medium"},
		{"OPTIONS", "info"},
		{"ACK", "medium"},
		{"BYE", "medium"},
	}

	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			got := classifySIPSeverity(tt.method)
			if got != tt.expected {
				t.Errorf("classifySIPSeverity(%q) = %q, want %q", tt.method, got, tt.expected)
			}
		})
	}
}

// ── Constructor and config tests ─────────────────────────

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)

	if a.common.SessionPrefix != "dionaea" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "dionaea")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/lib/dionaea/dionaea.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/lib/dionaea/dionaea.json")
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "dionaea" {
		t.Errorf("Name() = %q, want %q", a.Name(), "dionaea")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/dionaea.json"}, adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)

	err := a.HealthCheck(context.Background())
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
	if !os.IsNotExist(err) {
		t.Errorf("expected not-exist error, got: %v", err)
	}
}

// ── NATS subject tests ──────────────────────────────────

func TestTranslate_NATSSubject(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name        string
		eventType   string
		wantSubject string
	}{
		{"connection", "connection", "cicdecoy.decoy.events.test-smb-01.connection"},
		{"file_access", "download", "cicdecoy.decoy.events.test-smb-01.file.access"},
		{"auth_attempt", "login", "cicdecoy.decoy.events.test-smb-01.auth.attempt"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(dionaeaEvent{
				Type:   tt.eventType,
				ConnID: 1,
			})
			event, err := a.translate(raw)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if event == nil {
				t.Fatalf("expected event, got nil")
			}
			got := event.NATSSubject()
			if got != tt.wantSubject {
				t.Errorf("NATSSubject() = %q, want %q", got, tt.wantSubject)
			}
		})
	}
}

// ── Checkpoint tests ─────────────────────────────────────

func TestStart_CheckpointWriteAndResume(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dionaea.json")
	cpPath := filepath.Join(dir, "dionaea.ckpt")

	line1 := `{"type":"connection","connection":1,"local_host":"192.168.1.1","local_port":445,"remote_host":"10.0.0.1","remote_port":12345,"protocol":"smbd","transport":"tcp"}` + "\n"
	line2 := `{"type":"login","connection":2,"remote_host":"10.0.0.2","remote_port":54321,"protocol":"mysqld","username":"root","password":"pass"}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "dionaea",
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
			t.Fatalf("timed out waiting for events, got %d", len(received))
		}
	}
	cancel()
	<-done

	if len(received) != 2 {
		t.Fatalf("got %d events, want 2", len(received))
	}

	// Verify checkpoint was written.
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

	// Append a third event and restart with checkpoint.
	line3 := `{"type":"connection","connection":3,"local_host":"192.168.1.1","local_port":80,"remote_host":"10.0.0.3","remote_port":33333,"protocol":"httpd","transport":"tcp"}` + "\n"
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
		SessionPrefix: "dionaea",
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
		if e.EventType != "connection" {
			t.Errorf("resumed event type = %q, want %q", e.EventType, "connection")
		}
		if e.Data["protocol"] != "http" {
			t.Errorf("resumed event protocol = %v, want %q", e.Data["protocol"], "http")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resumed event")
	}
	cancel2()
	<-done2
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dionaea.json")

	line := `{"type":"connection","connection":1,"local_host":"192.168.1.1","local_port":445,"remote_host":"10.0.0.1","remote_port":12345,"protocol":"smbd","transport":"tcp"}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "dionaea",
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
	cancel()
}

func TestStart_NoBackfillSkipsExisting(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dionaea.json")

	line := `{"type":"connection","connection":1,"local_host":"192.168.1.1","local_port":445,"remote_host":"10.0.0.1","remote_port":12345,"protocol":"smbd","transport":"tcp"}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: false,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "dionaea",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	select {
	case e := <-events:
		t.Fatalf("unexpected event received: %+v", e)
	case <-ctx.Done():
		// Expected: no events
	}
}

func TestStart_LogRotationDetection(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dionaea.json")

	line1 := `{"type":"connection","connection":1,"local_host":"192.168.1.1","local_port":445,"remote_host":"10.0.0.1","remote_port":12345,"protocol":"smbd","transport":"tcp"}` + "\n"
	os.WriteFile(logPath, []byte(line1), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "dionaea",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	// Read the first event.
	select {
	case <-events:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first event")
	}

	// Simulate log rotation.
	time.Sleep(200 * time.Millisecond)
	line2 := `{"type":"login","connection":100,"remote_host":"10.0.0.99","remote_port":9999,"protocol":"ftpd","username":"ftp","password":"ftp"}` + "\n"
	os.WriteFile(logPath, []byte(line2), 0644)

	select {
	case e := <-events:
		if e.EventType != "auth.attempt" {
			t.Errorf("post-rotation EventType = %q, want %q", e.EventType, "auth.attempt")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for post-rotation event")
	}
	cancel()
}

// ── Metrics tests ────────────────────────────────────────

func TestMetrics_Counting(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dionaea.json")

	known := `{"type":"connection","connection":1,"local_host":"192.168.1.1","local_port":445,"remote_host":"10.0.0.1","remote_port":12345,"protocol":"smbd","transport":"tcp"}` + "\n"
	unknown := `{"type":"dcerpc_request","connection":2}` + "\n"
	os.WriteFile(logPath, []byte(known+unknown), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "dionaea",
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

	emitted, skipped, errors, lastEvent := a.Metrics()
	if emitted != 1 {
		t.Errorf("eventsEmitted = %d, want 1", emitted)
	}
	if skipped != 1 {
		t.Errorf("eventsSkipped = %d, want 1", skipped)
	}
	if errors != 0 {
		t.Errorf("errors = %d, want 0", errors)
	}
	if lastEvent.IsZero() {
		t.Error("lastEventTime should be set")
	}
}

func TestMetrics_Errors(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dionaea.json")

	os.WriteFile(logPath, []byte("not json\n"), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "dionaea",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	time.Sleep(300 * time.Millisecond)
	cancel()

	_, _, errors, _ := a.Metrics()
	if errors < 1 {
		t.Errorf("errors = %d, want >= 1", errors)
	}
}

// ── Checkpoint edge cases ────────────────────────────────

func TestSeekToStart_CheckpointExceedsFileSize(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dionaea.json")
	cpPath := filepath.Join(dir, "dionaea.ckpt")

	os.WriteFile(logPath, []byte(`{"type":"connection","connection":1,"protocol":"smbd","transport":"tcp"}`+"\n"), 0644)
	checkpoint.Write(cpPath, 999999)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       false,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "dionaea",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)

	done := make(chan struct{})
	go func() {
		_ = a.Start(ctx, events)
		close(done)
	}()

	select {
	case e := <-events:
		if e.EventType != "connection" {
			t.Errorf("EventType = %q, want %q", e.EventType, "connection")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out: should have read from beginning after oversized checkpoint")
	}
	cancel()
	<-done
}

// ── Large buffer test ────────────────────────────────────

func TestStart_LargeJSONLine(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dionaea.json")

	longURL := "http://evil.com/"
	for i := 0; i < 100000; i++ {
		longURL += "A"
	}
	line := fmt.Sprintf(`{"type":"download","connection":1,"remote_host":"10.0.0.1","remote_port":12345,"protocol":"httpd","url":"%s"}`, longURL) + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "dionaea",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	select {
	case e := <-events:
		if e.EventType != "file.access" {
			t.Errorf("EventType = %q, want %q", e.EventType, "file.access")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out: 1MB buffer should handle large lines")
	}
	cancel()
}
