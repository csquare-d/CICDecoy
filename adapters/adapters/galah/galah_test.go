package galah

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

func newTestAdapter() *GalahAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-galah-01",
		DecoyTier:     2,
		SessionPrefix: "galah",
	}, logger)
}

func TestTranslate_AttackDetected(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00Z","src_ip":"192.168.1.100","src_port":45678,"method":"GET","path":"/admin","headers":{"User-Agent":"Mozilla/5.0"},"response_status":200,"llm_model":"gpt-3.5","rule_matched":"admin_panel","attack_detected":true,"attack_type":"path_traversal"}`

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
	if event.SourceIP != "192.168.1.100" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "192.168.1.100")
	}
	if event.SourcePort != 45678 {
		t.Errorf("SourcePort = %d, want %d", event.SourcePort, 45678)
	}
	if event.Source.Decoy != "test-galah-01" {
		t.Errorf("Source.Decoy = %q, want %q", event.Source.Decoy, "test-galah-01")
	}
	if event.Adapter.Name != "galah" {
		t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "galah")
	}
	if event.Data["attack_type"] != "path_traversal" {
		t.Errorf("Data[attack_type] = %v, want %q", event.Data["attack_type"], "path_traversal")
	}
	if event.Data["llm_model"] != "gpt-3.5" {
		t.Errorf("Data[llm_model] = %v, want %q", event.Data["llm_model"], "gpt-3.5")
	}
	if event.Data["rule_matched"] != "admin_panel" {
		t.Errorf("Data[rule_matched] = %v, want %q", event.Data["rule_matched"], "admin_panel")
	}
	if event.Data["attack_detected"] != true {
		t.Errorf("Data[attack_detected] = %v, want true", event.Data["attack_detected"])
	}
	if event.Timestamp.Year() != 2026 {
		t.Errorf("Timestamp year = %d, want 2026", event.Timestamp.Year())
	}
}

func TestTranslate_LoginPath(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00Z","src_ip":"10.0.0.1","src_port":1234,"method":"POST","path":"/wp-login.php","headers":{},"response_status":200,"llm_model":"gpt-4","attack_detected":false}`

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
}

func TestTranslate_GenericConnection(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:00Z","src_ip":"10.0.0.1","src_port":1234,"method":"GET","path":"/index.html","headers":{},"response_status":200,"llm_model":"gpt-3.5","attack_detected":false}`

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
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        galahEvent
		wantType     string
		wantSeverity string
	}{
		{
			name: "attack_detected",
			input: galahEvent{
				Timestamp:      "2026-01-15T10:30:00Z",
				SrcIP:          "10.0.0.1",
				SrcPort:        1234,
				Method:         "GET",
				Path:           "/admin",
				AttackDetected: true,
				AttackType:     "sqli",
			},
			wantType:     "command.exec",
			wantSeverity: "high",
		},
		{
			name: "login_path",
			input: galahEvent{
				Timestamp:      "2026-01-15T10:30:00Z",
				SrcIP:          "10.0.0.1",
				SrcPort:        1234,
				Method:         "POST",
				Path:           "/login",
				AttackDetected: false,
			},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
		},
		{
			name: "signin_path",
			input: galahEvent{
				Timestamp:      "2026-01-15T10:30:00Z",
				SrcIP:          "10.0.0.1",
				SrcPort:        1234,
				Method:         "POST",
				Path:           "/signin",
				AttackDetected: false,
			},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
		},
		{
			name: "generic_page",
			input: galahEvent{
				Timestamp:      "2026-01-15T10:30:00Z",
				SrcIP:          "10.0.0.1",
				SrcPort:        1234,
				Method:         "GET",
				Path:           "/about",
				AttackDetected: false,
			},
			wantType:     "connection",
			wantSeverity: "info",
		},
		{
			name: "attack_on_login_path_is_attack",
			input: galahEvent{
				Timestamp:      "2026-01-15T10:30:00Z",
				SrcIP:          "10.0.0.1",
				SrcPort:        1234,
				Method:         "POST",
				Path:           "/login",
				AttackDetected: true,
				AttackType:     "brute_force",
			},
			wantType:     "command.exec",
			wantSeverity: "high",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(tt.input)
			event, err := a.translate(raw)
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
			if event.Adapter.Name != "galah" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "galah")
			}
			if event.Version != "1.0" {
				t.Errorf("Version = %q, want %q", event.Version, "1.0")
			}
		})
	}
}

func TestIsLoginPath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"login", "/login", true},
		{"wp_login", "/wp-login.php", true},
		{"signin", "/signin", true},
		{"sign_in", "/sign-in", true},
		{"auth", "/auth", true},
		{"admin_login", "/admin/login", true},
		{"user_login", "/user/login", true},
		{"session", "/session/new", true},
		{"generic", "/about", false},
		{"index", "/index.html", false},
		{"api", "/api/v1/data", false},
		{"empty", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isLoginPath(tt.path)
			if got != tt.want {
				t.Errorf("isLoginPath(%q) = %v, want %v", tt.path, got, tt.want)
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
		{"partial_json", `{"timestamp": "2026-01-15T10:30:00Z"`},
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

	tests := []struct {
		name        string
		raw         string
		wantSubject string
	}{
		{"attack", `{"timestamp":"2026-01-15T10:30:00Z","src_ip":"10.0.0.1","src_port":1234,"method":"GET","path":"/admin","attack_detected":true,"attack_type":"xss"}`, "cicdecoy.decoy.events.test-galah-01.command.exec"},
		{"login", `{"timestamp":"2026-01-15T10:30:00Z","src_ip":"10.0.0.1","src_port":1234,"method":"POST","path":"/login","attack_detected":false}`, "cicdecoy.decoy.events.test-galah-01.auth.attempt"},
		{"generic", `{"timestamp":"2026-01-15T10:30:00Z","src_ip":"10.0.0.1","src_port":1234,"method":"GET","path":"/about","attack_detected":false}`, "cicdecoy.decoy.events.test-galah-01.connection"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := a.translate([]byte(tt.raw))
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
	if a.Name() != "galah" {
		t.Errorf("Name() = %q, want %q", a.Name(), "galah")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/galah/galah.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/galah/galah.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	if a.common.SessionPrefix != "galah" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "galah")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/path/galah.json"}, adapter.Config{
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
	logPath := filepath.Join(dir, "galah.json")
	cpPath := filepath.Join(dir, "galah.ckpt")

	line1 := `{"timestamp":"2026-01-15T10:30:00Z","src_ip":"10.0.0.1","src_port":1234,"method":"GET","path":"/admin","headers":{},"response_status":200,"llm_model":"gpt-3.5","attack_detected":true,"attack_type":"xss"}` + "\n"
	line2 := `{"timestamp":"2026-01-15T10:30:05Z","src_ip":"10.0.0.2","src_port":5678,"method":"GET","path":"/about","headers":{},"response_status":200,"attack_detected":false}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "galah",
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

	line3 := `{"timestamp":"2026-01-15T10:30:10Z","src_ip":"10.0.0.3","src_port":9999,"method":"POST","path":"/login","headers":{},"response_status":200,"attack_detected":false}` + "\n"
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
		SessionPrefix: "galah",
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
		if e.SourceIP != "10.0.0.3" {
			t.Errorf("resumed event IP = %q, want %q", e.SourceIP, "10.0.0.3")
		}
		if e.EventType != "auth.attempt" {
			t.Errorf("resumed event type = %q, want %q", e.EventType, "auth.attempt")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resumed event")
	}
	cancel2()
	<-done2
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "galah.json")

	line := `{"timestamp":"2026-01-15T10:30:00Z","src_ip":"10.0.0.1","src_port":1234,"method":"GET","path":"/about","headers":{},"response_status":200,"attack_detected":false}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "galah",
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
		t.Fatal("timed out")
	}
}

func TestMetrics_Counting(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "galah.json")

	known := `{"timestamp":"2026-01-15T10:30:00Z","src_ip":"10.0.0.1","src_port":1234,"method":"GET","path":"/about","headers":{},"response_status":200,"attack_detected":false}` + "\n"
	os.WriteFile(logPath, []byte(known), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "galah",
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
