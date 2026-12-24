package opencanary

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

func newTestAdapter() *OpenCanaryAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-canary-01",
		DecoyTier:     2,
		SessionPrefix: "opencanary",
	}, logger)
}

func TestTranslate_SSHLoginAttempt(t *testing.T) {
	a := newTestAdapter()

	raw := `{"dst_host":"10.0.0.5","dst_port":22,"local_time":"2026-01-15 10:30:00.123456","local_time_adjusted":"2026-01-15 10:30:00.123456","logdata":{"PASSWORD":"admin123","USERNAME":"root"},"logtype":4002,"node_id":"opencanary-01","src_host":"192.168.1.100","src_port":45678,"utc_time":"2026-01-15T10:30:00.123456Z"}`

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
	if event.Source.Decoy != "test-canary-01" {
		t.Errorf("Source.Decoy = %q, want %q", event.Source.Decoy, "test-canary-01")
	}
	if event.Source.Tier != 2 {
		t.Errorf("Source.Tier = %d, want %d", event.Source.Tier, 2)
	}
	if event.Adapter.OriginalEventID != "4002" {
		t.Errorf("Adapter.OriginalEventID = %q, want %q", event.Adapter.OriginalEventID, "4002")
	}
	if event.Data["username"] != "root" {
		t.Errorf("Data[username] = %v, want %q", event.Data["username"], "root")
	}
	if event.Data["password"] != "admin123" {
		t.Errorf("Data[password] = %v, want %q", event.Data["password"], "admin123")
	}
	if event.Data["protocol"] != "ssh" {
		t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], "ssh")
	}
	if event.Timestamp.Year() != 2026 {
		t.Errorf("Timestamp year = %d, want 2026", event.Timestamp.Year())
	}
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		logType      int
		logData      map[string]any
		wantType     string
		wantSeverity string
		wantNil      bool
		checkData    map[string]any
	}{
		{
			name:         "ssh_login_attempt",
			logType:      4002,
			logData:      map[string]any{"USERNAME": "root", "PASSWORD": "toor"},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
			checkData:    map[string]any{"username": "root", "password": "toor", "protocol": "ssh"},
		},
		{
			name:         "ftp_login_attempt",
			logType:      2000,
			logData:      map[string]any{"USERNAME": "anonymous", "PASSWORD": "guest"},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
			checkData:    map[string]any{"username": "anonymous", "protocol": "ftp"},
		},
		{
			name:         "mysql_login_attempt",
			logType:      6001,
			logData:      map[string]any{"USERNAME": "admin", "PASSWORD": "password"},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
			checkData:    map[string]any{"username": "admin", "protocol": "mysql"},
		},
		{
			name:         "rdp_login_attempt",
			logType:      7001,
			logData:      map[string]any{"USERNAME": "administrator", "PASSWORD": "P@ssw0rd"},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
			checkData:    map[string]any{"protocol": "rdp"},
		},
		{
			name:         "vnc_login_attempt",
			logType:      8001,
			logData:      map[string]any{"USERNAME": "", "PASSWORD": "vnc123"},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
			checkData:    map[string]any{"protocol": "vnc"},
		},
		{
			name:         "mssql_login_attempt",
			logType:      15001,
			logData:      map[string]any{"USERNAME": "sa", "PASSWORD": "sa"},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
			checkData:    map[string]any{"username": "sa", "protocol": "mssql"},
		},
		{
			name:         "http_get",
			logType:      3001,
			logData:      map[string]any{"METHOD": "GET", "PATH": "/admin", "USERAGENT": "Mozilla/5.0"},
			wantType:     "command.exec",
			wantSeverity: "info",
			checkData:    map[string]any{"method": "GET", "path": "/admin", "user_agent": "Mozilla/5.0", "protocol": "http"},
		},
		{
			name:         "http_post_login",
			logType:      3002,
			logData:      map[string]any{"METHOD": "POST", "PATH": "/login", "USERNAME": "admin", "PASSWORD": "secret"},
			wantType:     "command.exec",
			wantSeverity: "medium",
			checkData:    map[string]any{"method": "POST", "path": "/login", "username": "admin", "protocol": "http"},
		},
		{
			name:         "smb_file_open",
			logType:      5001,
			logData:      map[string]any{"FILENAME": "\\\\share\\secret.docx"},
			wantType:     "file.access",
			wantSeverity: "medium",
			checkData:    map[string]any{"filename": "\\\\share\\secret.docx", "protocol": "smb"},
		},
		{
			name:         "redis_command",
			logType:      10001,
			logData:      map[string]any{"CMD": "INFO"},
			wantType:     "command.exec",
			wantSeverity: "medium",
			checkData:    map[string]any{"command": "INFO", "protocol": "redis"},
		},
		{
			name:         "syn_scan",
			logType:      99000,
			logData:      map[string]any{},
			wantType:     "connection",
			wantSeverity: "high",
			checkData:    map[string]any{"scan_type": "syn"},
		},
		{
			name:         "generic_connection",
			logType:      1001,
			logData:      map[string]any{},
			wantType:     "connection",
			wantSeverity: "info",
			checkData:    map[string]any{"protocol": "generic"},
		},
		{
			name:         "ssh_new_connection",
			logType:      4001,
			logData:      map[string]any{},
			wantType:     "connection",
			wantSeverity: "info",
			checkData:    map[string]any{"protocol": "ssh"},
		},
		{
			name:         "snmp_community",
			logType:      9001,
			logData:      map[string]any{"COMMUNITY_STRING": "public"},
			wantType:     "connection",
			wantSeverity: "info",
			checkData:    map[string]any{"community_string": "public", "protocol": "snmp"},
		},
		{
			name:         "ntp_monlist",
			logType:      11001,
			logData:      map[string]any{},
			wantType:     "connection",
			wantSeverity: "info",
			checkData:    map[string]any{"protocol": "ntp"},
		},
		{
			name:         "tftp_request",
			logType:      12001,
			logData:      map[string]any{},
			wantType:     "connection",
			wantSeverity: "info",
			checkData:    map[string]any{"protocol": "tftp"},
		},
		{
			name:         "git_clone",
			logType:      13001,
			logData:      map[string]any{},
			wantType:     "connection",
			wantSeverity: "info",
			checkData:    map[string]any{"protocol": "git"},
		},
		{
			name:    "unknown_logtype",
			logType: 99999,
			logData: map[string]any{},
			wantNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oc := openCanaryEvent{
				DstHost: "10.0.0.5",
				DstPort: 22,
				LogData: tt.logData,
				LogType: tt.logType,
				NodeID:  "canary-01",
				SrcHost: "192.168.1.100",
				SrcPort: 45678,
				UTCTime: "2026-01-15T10:30:00.123456Z",
			}
			raw, err := json.Marshal(oc)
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
			if event.Adapter.Name != "opencanary" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "opencanary")
			}
			if event.Version != "1.0" {
				t.Errorf("Version = %q, want %q", event.Version, "1.0")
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

func TestTranslate_TimestampParsing(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name     string
		utcTime  string
		local    string
		wantYear int
	}{
		{"utc_timestamp", "2026-01-15T10:30:00.123456Z", "", 2026},
		{"local_fallback", "", "2025-06-20 14:00:00.000000", 2025},
		{"both_prefer_utc", "2026-01-15T10:30:00.123456Z", "2025-06-20 14:00:00.000000", 2026},
		{"neither", "", "", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oc := openCanaryEvent{
				LogType: 1001,
				NodeID:  "n1",
				UTCTime: tt.utcTime,
				LocalTime: tt.local,
			}
			raw, _ := json.Marshal(oc)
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

	oc := openCanaryEvent{
		LogType: 4002,
		NodeID:  "n1",
		LogData: map[string]any{"USERNAME": "root", "PASSWORD": "test123"},
		UTCTime: "2026-01-15T10:30:00.123456Z",
	}
	raw, _ := json.Marshal(oc)
	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	pwHash, ok := event.Data["password_hash"]
	if !ok {
		t.Fatal("password_hash missing from auth event data")
	}
	hashStr, ok := pwHash.(string)
	if !ok || hashStr == "" {
		t.Fatal("password_hash should be a non-empty string")
	}
	if len(hashStr) != 64 {
		t.Errorf("password_hash length = %d, want 64", len(hashStr))
	}

	hash2 := hashPassword("test123")
	if hashStr != hash2 {
		t.Error("password hash mismatch for same password")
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
		{"partial_json", `{"logtype": 4002`},
		{"array_instead_of_object", `[1, 2, 3]`},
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

	tests := []struct {
		name        string
		logType     int
		wantSubject string
	}{
		{"auth_attempt", 4002, "cicdecoy.decoy.events.test-canary-01.auth.attempt"},
		{"command_exec", 3001, "cicdecoy.decoy.events.test-canary-01.command.exec"},
		{"file_access", 5001, "cicdecoy.decoy.events.test-canary-01.file.access"},
		{"connection", 1001, "cicdecoy.decoy.events.test-canary-01.connection"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oc := openCanaryEvent{
				LogType: tt.logType,
				NodeID:  "n1",
				LogData: map[string]any{"USERNAME": "root", "PASSWORD": "pw"},
				UTCTime: "2026-01-15T10:30:00.123456Z",
			}
			raw, _ := json.Marshal(oc)
			event, err := a.translate(raw)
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

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "opencanary" {
		t.Errorf("Name() = %q, want %q", a.Name(), "opencanary")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/opencanary/opencanary.log" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/opencanary/opencanary.log")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	if a.common.SessionPrefix != "opencanary" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "opencanary")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/path/opencanary.log"}, adapter.Config{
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
	logPath := filepath.Join(dir, "opencanary.log")
	cpPath := filepath.Join(dir, "opencanary.ckpt")

	line1 := `{"dst_host":"10.0.0.5","dst_port":22,"logdata":{},"logtype":1001,"node_id":"n1","src_host":"192.168.1.1","src_port":1234,"utc_time":"2026-01-15T10:30:00.123456Z"}` + "\n"
	line2 := `{"dst_host":"10.0.0.5","dst_port":22,"logdata":{"USERNAME":"root","PASSWORD":"pw"},"logtype":4002,"node_id":"n1","src_host":"192.168.1.2","src_port":5678,"utc_time":"2026-01-15T10:31:00.123456Z"}` + "\n"
	if err := os.WriteFile(logPath, []byte(line1+line2), 0644); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "opencanary",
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
	if received[0].EventType != "connection" {
		t.Errorf("event[0].EventType = %q, want %q", received[0].EventType, "connection")
	}
	if received[1].EventType != "auth.attempt" {
		t.Errorf("event[1].EventType = %q, want %q", received[1].EventType, "auth.attempt")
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

	line3 := `{"dst_host":"10.0.0.5","dst_port":445,"logdata":{"FILENAME":"secret.txt"},"logtype":5001,"node_id":"n1","src_host":"192.168.1.3","src_port":9999,"utc_time":"2026-01-15T10:32:00.123456Z"}` + "\n"
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(line3)
	f.Close()

	a2 := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       false,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "opencanary",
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
		if e.EventType != "file.access" {
			t.Errorf("resumed event type = %q, want %q", e.EventType, "file.access")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resumed event")
	}
	cancel2()
	<-done2
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "opencanary.log")

	line := `{"dst_host":"10.0.0.5","dst_port":22,"logdata":{},"logtype":4001,"node_id":"n1","src_host":"192.168.1.1","src_port":1234,"utc_time":"2026-01-15T10:30:00.123456Z"}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "opencanary",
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

func TestStart_E2E_RealisticLogLines(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "opencanary.log")

	lines := []string{
		`{"dst_host":"10.0.0.5","dst_port":22,"logdata":{},"logtype":4001,"node_id":"oc-prod-01","src_host":"203.0.113.50","src_port":52341,"utc_time":"2026-01-15T08:00:00.000000Z"}`,
		`{"dst_host":"10.0.0.5","dst_port":22,"logdata":{"USERNAME":"root","PASSWORD":"123456"},"logtype":4002,"node_id":"oc-prod-01","src_host":"203.0.113.50","src_port":52341,"utc_time":"2026-01-15T08:00:01.100000Z"}`,
		`{"dst_host":"10.0.0.5","dst_port":80,"logdata":{"METHOD":"GET","PATH":"/robots.txt","USERAGENT":"Googlebot/2.1"},"logtype":3001,"node_id":"oc-prod-01","src_host":"198.51.100.20","src_port":48000,"utc_time":"2026-01-15T08:01:00.000000Z"}`,
		`{"dst_host":"10.0.0.5","dst_port":3306,"logdata":{"USERNAME":"root","PASSWORD":""},"logtype":6001,"node_id":"oc-prod-01","src_host":"203.0.113.75","src_port":60100,"utc_time":"2026-01-15T08:02:00.000000Z"}`,
		`{"dst_host":"10.0.0.5","dst_port":445,"logdata":{"FILENAME":"\\\\SHARE\\confidential.xlsx"},"logtype":5001,"node_id":"oc-prod-01","src_host":"10.10.10.50","src_port":49500,"utc_time":"2026-01-15T08:03:00.000000Z"}`,
		`{"dst_host":"10.0.0.5","dst_port":0,"logdata":{},"logtype":99000,"node_id":"oc-prod-01","src_host":"185.220.101.1","src_port":0,"utc_time":"2026-01-15T08:04:00.000000Z"}`,
		`{"dst_host":"10.0.0.5","dst_port":6379,"logdata":{"CMD":"CONFIG GET *"},"logtype":10001,"node_id":"oc-prod-01","src_host":"203.0.113.90","src_port":55000,"utc_time":"2026-01-15T08:05:00.000000Z"}`,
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
		DecoyName:     "prod-canary",
		DecoyTier:     3,
		SessionPrefix: "opencanary",
	}, logger)

	events := make(chan schema.Event, 20)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	expectedTypes := []string{
		"connection",
		"auth.attempt",
		"command.exec",
		"auth.attempt",
		"file.access",
		"connection",
		"command.exec",
	}

	var received []schema.Event
	for i := 0; i < len(expectedTypes); i++ {
		select {
		case e := <-events:
			received = append(received, e)
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out after %d events, want %d", len(received), len(expectedTypes))
		}
	}

	for i, want := range expectedTypes {
		if received[i].EventType != want {
			t.Errorf("event[%d].EventType = %q, want %q", i, received[i].EventType, want)
		}
		if received[i].Source.Decoy != "prod-canary" {
			t.Errorf("event[%d].Source.Decoy = %q, want %q", i, received[i].Source.Decoy, "prod-canary")
		}
		if received[i].Adapter.Name != "opencanary" {
			t.Errorf("event[%d].Adapter.Name = %q, want %q", i, received[i].Adapter.Name, "opencanary")
		}
	}

	if received[5].Severity != "high" {
		t.Errorf("SYN scan severity = %q, want %q", received[5].Severity, "high")
	}
}

func TestMetrics_Counting(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "opencanary.log")

	known := `{"dst_host":"10.0.0.5","dst_port":22,"logdata":{},"logtype":4001,"node_id":"n1","src_host":"192.168.1.1","src_port":1234,"utc_time":"2026-01-15T10:30:00.123456Z"}` + "\n"
	unknown := `{"dst_host":"10.0.0.5","dst_port":22,"logdata":{},"logtype":99999,"node_id":"n1","src_host":"192.168.1.1","src_port":1234,"utc_time":"2026-01-15T10:30:00.123456Z"}` + "\n"
	os.WriteFile(logPath, []byte(known+unknown), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "opencanary",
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
