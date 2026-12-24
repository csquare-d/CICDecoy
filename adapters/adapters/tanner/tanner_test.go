package tanner

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/schema"
)

func newTestAdapter() *TannerAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-web-01",
		DecoyTier:     2,
		SessionPrefix: "tanner",
	}, logger)
}

func TestTranslate_AuthAttempt(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00","session_id":"abc123","peer":{"ip":"192.168.1.100","port":45678},"path":"/admin/login.php","method":"POST","headers":{"User-Agent":"Mozilla/5.0","Host":"example.com"},"attack_type":"","classification":{"type":"","confidence":0},"response_status":200,"cookies":{},"post_data":{"username":"admin","password":"' OR 1=1--"}}`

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
	if event.SessionID != "tanner-abc123" {
		t.Errorf("SessionID = %q, want %q", event.SessionID, "tanner-abc123")
	}
	if event.Data["path"] != "/admin/login.php" {
		t.Errorf("Data[path] = %v, want %q", event.Data["path"], "/admin/login.php")
	}
}

func TestTranslate_AttackType_SQLi(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00","session_id":"def456","peer":{"ip":"10.0.0.5","port":12345},"path":"/search","method":"GET","headers":{"User-Agent":"sqlmap"},"attack_type":"sqli","classification":{"type":"sqli","confidence":0.95},"response_status":200,"cookies":{},"post_data":{}}`

	event, err := a.translate([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "command.exec" {
		t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
	}
	if event.Severity != "high" {
		t.Errorf("Severity = %q, want %q", event.Severity, "high")
	}
	if event.Data["attack_type"] != "sqli" {
		t.Errorf("Data[attack_type] = %v, want %q", event.Data["attack_type"], "sqli")
	}
	if event.Data["confidence"] != 0.95 {
		t.Errorf("Data[confidence] = %v, want %v", event.Data["confidence"], 0.95)
	}
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        string
		wantType     string
		wantSeverity string
		checkData    map[string]any
	}{
		{
			name:         "xss_attack",
			input:        `{"timestamp":"2026-01-15T10:30:00","session_id":"s1","peer":{"ip":"10.0.0.1","port":1111},"path":"/comment","method":"POST","headers":{},"attack_type":"xss","classification":{"type":"xss","confidence":0.9},"response_status":200,"cookies":{},"post_data":{}}`,
			wantType:     "command.exec",
			wantSeverity: "high",
			checkData:    map[string]any{"attack_type": "xss"},
		},
		{
			name:         "rfi_attack",
			input:        `{"timestamp":"2026-01-15T10:30:00","session_id":"s2","peer":{"ip":"10.0.0.2","port":2222},"path":"/include","method":"GET","headers":{},"attack_type":"rfi","classification":{"type":"rfi","confidence":0.85},"response_status":200,"cookies":{},"post_data":{}}`,
			wantType:     "command.exec",
			wantSeverity: "high",
			checkData:    map[string]any{"attack_type": "rfi"},
		},
		{
			name:         "lfi_attack",
			input:        `{"timestamp":"2026-01-15T10:30:00","session_id":"s3","peer":{"ip":"10.0.0.3","port":3333},"path":"/read","method":"GET","headers":{},"attack_type":"lfi","classification":{"type":"lfi","confidence":0.88},"response_status":200,"cookies":{},"post_data":{}}`,
			wantType:     "command.exec",
			wantSeverity: "high",
			checkData:    map[string]any{"attack_type": "lfi"},
		},
		{
			name:         "cmd_injection",
			input:        `{"timestamp":"2026-01-15T10:30:00","session_id":"s4","peer":{"ip":"10.0.0.4","port":4444},"path":"/exec","method":"POST","headers":{},"attack_type":"cmd_injection","classification":{"type":"cmd_injection","confidence":0.92},"response_status":200,"cookies":{},"post_data":{}}`,
			wantType:     "command.exec",
			wantSeverity: "high",
			checkData:    map[string]any{"attack_type": "cmd_injection"},
		},
		{
			name:         "sensitive_file_etc_passwd",
			input:        `{"timestamp":"2026-01-15T10:30:00","session_id":"s5","peer":{"ip":"10.0.0.5","port":5555},"path":"/../../etc/passwd","method":"GET","headers":{},"attack_type":"","classification":{"type":"","confidence":0},"response_status":200,"cookies":{},"post_data":{}}`,
			wantType:     "file.access",
			wantSeverity: "high",
			checkData:    map[string]any{"path": "/../../etc/passwd"},
		},
		{
			name:         "sensitive_file_env",
			input:        `{"timestamp":"2026-01-15T10:30:00","session_id":"s6","peer":{"ip":"10.0.0.6","port":6666},"path":"/.env","method":"GET","headers":{},"attack_type":"","classification":{"type":"","confidence":0},"response_status":200,"cookies":{},"post_data":{}}`,
			wantType:     "file.access",
			wantSeverity: "high",
			checkData:    map[string]any{"path": "/.env"},
		},
		{
			name:         "sensitive_file_wp_config",
			input:        `{"timestamp":"2026-01-15T10:30:00","session_id":"s7","peer":{"ip":"10.0.0.7","port":7777},"path":"/wp-config.php","method":"GET","headers":{},"attack_type":"","classification":{"type":"","confidence":0},"response_status":200,"cookies":{},"post_data":{}}`,
			wantType:     "file.access",
			wantSeverity: "high",
			checkData:    map[string]any{"path": "/wp-config.php"},
		},
		{
			name:         "generic_get_request",
			input:        `{"timestamp":"2026-01-15T10:30:00","session_id":"s8","peer":{"ip":"10.0.0.8","port":8888},"path":"/index.html","method":"GET","headers":{"User-Agent":"Mozilla/5.0"},"attack_type":"","classification":{"type":"","confidence":0},"response_status":200,"cookies":{},"post_data":{}}`,
			wantType:     "connection",
			wantSeverity: "info",
			checkData:    map[string]any{"protocol": "http"},
		},
		{
			name:         "post_with_credentials",
			input:        `{"timestamp":"2026-01-15T10:30:00","session_id":"s9","peer":{"ip":"10.0.0.9","port":9999},"path":"/login","method":"POST","headers":{},"attack_type":"","classification":{"type":"","confidence":0},"response_status":200,"cookies":{},"post_data":{"user":"admin","pass":"secret"}}`,
			wantType:     "auth.attempt",
			wantSeverity: "medium",
			checkData:    map[string]any{"path": "/login"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := a.translate([]byte(tt.input))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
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
			if event.Adapter.Name != "tanner" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "tanner")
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
		name      string
		timestamp string
		wantYear  int
	}{
		{"valid_timestamp", "2026-01-15T10:30:00", 2026},
		{"invalid_timestamp", "not-a-timestamp", 0},
		{"empty_timestamp", "", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(tannerEvent{
				Timestamp: tt.timestamp,
				SessionID: "s1",
				Peer:      tannerPeer{IP: "10.0.0.1", Port: 1234},
				Path:      "/index.html",
				Method:    "GET",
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

func TestTranslate_MalformedJSON(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name  string
		input string
	}{
		{"empty_string", ""},
		{"not_json", "this is not json"},
		{"partial_json", `{"timestamp": "2026-01-15T10:30:00"`},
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

func TestTranslate_AttackTypeTakesPriorityOverAuthAttempt(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00","session_id":"s1","peer":{"ip":"10.0.0.1","port":1234},"path":"/login","method":"POST","headers":{},"attack_type":"sqli","classification":{"type":"sqli","confidence":0.95},"response_status":200,"cookies":{},"post_data":{"username":"admin","password":"' OR 1=1--"}}`

	event, err := a.translate([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "auth.attempt" {
		t.Errorf("EventType = %q, want %q (credentials should take priority)", event.EventType, "auth.attempt")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)

	if a.common.SessionPrefix != "tanner" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "tanner")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/tanner/tanner.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/tanner/tanner.json")
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "tanner" {
		t.Errorf("Name() = %q, want %q", a.Name(), "tanner")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/path/tanner.json"}, adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)

	err := a.HealthCheck(context.Background())
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestHasCredentials(t *testing.T) {
	tests := []struct {
		name     string
		postData map[string]string
		want     bool
	}{
		{"username_field", map[string]string{"username": "admin"}, true},
		{"password_field", map[string]string{"password": "secret"}, true},
		{"user_field", map[string]string{"user": "admin"}, true},
		{"pass_field", map[string]string{"pass": "secret"}, true},
		{"login_field", map[string]string{"login": "admin"}, true},
		{"email_field", map[string]string{"email": "admin@test.com"}, true},
		{"no_credentials", map[string]string{"search": "test"}, false},
		{"empty_post_data", map[string]string{}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hasCredentials(tt.postData)
			if got != tt.want {
				t.Errorf("hasCredentials(%v) = %v, want %v", tt.postData, got, tt.want)
			}
		})
	}
}

func TestIsSensitiveFilePath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"etc_passwd", "/etc/passwd", true},
		{"etc_shadow", "/etc/shadow", true},
		{"dotenv", "/.env", true},
		{"wp_config", "/wp-config.php", true},
		{"normal_path", "/index.html", false},
		{"normal_css", "/style.css", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isSensitiveFilePath(tt.path)
			if got != tt.want {
				t.Errorf("isSensitiveFilePath(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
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
			`{"timestamp":"2026-01-15T10:30:00","session_id":"s1","peer":{"ip":"10.0.0.1","port":1234},"path":"/index.html","method":"GET","headers":{},"attack_type":"","classification":{"type":"","confidence":0},"response_status":200,"cookies":{},"post_data":{}}`,
			"cicdecoy.decoy.events.test-web-01.connection",
		},
		{
			"command_exec",
			`{"timestamp":"2026-01-15T10:30:00","session_id":"s2","peer":{"ip":"10.0.0.2","port":2345},"path":"/search","method":"GET","headers":{},"attack_type":"sqli","classification":{"type":"sqli","confidence":0.9},"response_status":200,"cookies":{},"post_data":{}}`,
			"cicdecoy.decoy.events.test-web-01.command.exec",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := a.translate([]byte(tt.input))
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
	logPath := dir + "/tanner.json"

	line := `{"timestamp":"2026-01-15T10:30:00","session_id":"s1","peer":{"ip":"10.0.0.1","port":1234},"path":"/index.html","method":"GET","headers":{},"attack_type":"","classification":{"type":"","confidence":0},"response_status":200,"cookies":{},"post_data":{}}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "tanner",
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
