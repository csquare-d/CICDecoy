package hellpot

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

func newTestAdapter() *HellPotAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-tarpit-01",
		DecoyTier:     1,
		SessionPrefix: "hellpot",
	}, logger)
}

func TestTranslate_TarpitRequest(t *testing.T) {
	a := newTestAdapter()

	raw := `{"time":"2026-01-15T10:30:00Z","src":"192.168.1.100:45678","path":"/wp-login.php","method":"GET","user_agent":"WPScan v3.8","bytes_sent":1048576,"duration_ms":30000,"status":"tarpit"}`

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
	if event.Severity != "medium" {
		t.Errorf("Severity = %q, want %q (30s duration)", event.Severity, "medium")
	}
	if event.SourceIP != "192.168.1.100" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "192.168.1.100")
	}
	if event.SourcePort != 45678 {
		t.Errorf("SourcePort = %d, want %d", event.SourcePort, 45678)
	}
	if event.Source.Decoy != "test-tarpit-01" {
		t.Errorf("Source.Decoy = %q, want %q", event.Source.Decoy, "test-tarpit-01")
	}
	if event.Adapter.Name != "hellpot" {
		t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "hellpot")
	}
	if event.Data["path"] != "/wp-login.php" {
		t.Errorf("Data[path] = %v, want %q", event.Data["path"], "/wp-login.php")
	}
	if event.Data["user_agent"] != "WPScan v3.8" {
		t.Errorf("Data[user_agent] = %v, want %q", event.Data["user_agent"], "WPScan v3.8")
	}
	if event.Data["bytes_sent"] != int64(1048576) {
		t.Errorf("Data[bytes_sent] = %v (%T), want %d", event.Data["bytes_sent"], event.Data["bytes_sent"], 1048576)
	}
	if event.Data["duration_ms"] != int64(30000) {
		t.Errorf("Data[duration_ms] = %v (%T), want %d", event.Data["duration_ms"], event.Data["duration_ms"], 30000)
	}
	if event.Data["tarpit"] != true {
		t.Errorf("Data[tarpit] = %v, want true", event.Data["tarpit"])
	}
	if event.Timestamp.Year() != 2026 {
		t.Errorf("Timestamp year = %d, want 2026", event.Timestamp.Year())
	}
}

func TestTranslate_DurationSeverity(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		durationMs   int64
		wantSeverity string
	}{
		{"short_5s", 5000, "info"},
		{"boundary_10s", 10000, "medium"},
		{"medium_30s", 30000, "medium"},
		{"boundary_60s", 60000, "high"},
		{"long_120s", 120000, "high"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			he := hellpotEvent{
				Time:       "2026-01-15T10:30:00Z",
				Src:        "10.0.0.1:1234",
				Path:       "/test",
				Method:     "GET",
				UserAgent:  "test",
				BytesSent:  100,
				DurationMs: tt.durationMs,
				Status:     "tarpit",
			}
			raw, _ := json.Marshal(he)
			event, err := a.translate(raw)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if event == nil {
				t.Fatal("expected event, got nil")
			}
			if event.Severity != tt.wantSeverity {
				t.Errorf("Severity = %q, want %q for duration %dms", event.Severity, tt.wantSeverity, tt.durationMs)
			}
		})
	}
}

func TestClassifyDurationSeverity(t *testing.T) {
	tests := []struct {
		name     string
		duration float64
		want     string
	}{
		{"zero", 0, "info"},
		{"short", 5.0, "info"},
		{"just_under_10s", 9.9, "info"},
		{"ten_seconds", 10.0, "medium"},
		{"thirty_seconds", 30.0, "medium"},
		{"one_minute", 60.0, "high"},
		{"five_minutes", 300.0, "high"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyDurationSeverity(tt.duration)
			if got != tt.want {
				t.Errorf("classifyDurationSeverity(%v) = %q, want %q", tt.duration, got, tt.want)
			}
		})
	}
}

func TestParseSrcAddr(t *testing.T) {
	tests := []struct {
		name     string
		src      string
		wantIP   string
		wantPort int
	}{
		{"valid", "192.168.1.100:45678", "192.168.1.100", 45678},
		{"no_port", "192.168.1.100", "192.168.1.100", 0},
		{"empty", "", "", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip, port := parseSrcAddr(tt.src)
			if ip != tt.wantIP {
				t.Errorf("IP = %q, want %q", ip, tt.wantIP)
			}
			if port != tt.wantPort {
				t.Errorf("Port = %d, want %d", port, tt.wantPort)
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
		{"partial_json", `{"time": "2026-01-15T10:30:00Z"`},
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

	raw := `{"time":"2026-01-15T10:30:00Z","src":"10.0.0.1:1234","path":"/test","method":"GET","user_agent":"test","bytes_sent":100,"duration_ms":5000,"status":"tarpit"}`
	event, err := a.translate([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "cicdecoy.decoy.events.test-tarpit-01.connection"
	if got := event.NATSSubject(); got != want {
		t.Errorf("NATSSubject() = %q, want %q", got, want)
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "hellpot" {
		t.Errorf("Name() = %q, want %q", a.Name(), "hellpot")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/hellpot/hellpot.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/hellpot/hellpot.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	if a.common.SessionPrefix != "hellpot" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "hellpot")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/path/hellpot.json"}, adapter.Config{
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
	logPath := filepath.Join(dir, "hellpot.json")
	cpPath := filepath.Join(dir, "hellpot.ckpt")

	line1 := `{"time":"2026-01-15T10:30:00Z","src":"10.0.0.1:1234","path":"/wp-login.php","method":"GET","user_agent":"scanner","bytes_sent":500,"duration_ms":5000,"status":"tarpit"}` + "\n"
	line2 := `{"time":"2026-01-15T10:30:30Z","src":"10.0.0.2:5678","path":"/admin","method":"GET","user_agent":"bot","bytes_sent":1000,"duration_ms":15000,"status":"tarpit"}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "hellpot",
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

	line3 := `{"time":"2026-01-15T10:31:00Z","src":"10.0.0.3:9999","path":"/robots.txt","method":"GET","user_agent":"crawler","bytes_sent":200,"duration_ms":2000,"status":"tarpit"}` + "\n"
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
		SessionPrefix: "hellpot",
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
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resumed event")
	}
	cancel2()
	<-done2
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "hellpot.json")

	line := `{"time":"2026-01-15T10:30:00Z","src":"10.0.0.1:1234","path":"/test","method":"GET","user_agent":"test","bytes_sent":100,"duration_ms":5000,"status":"tarpit"}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "hellpot",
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
	logPath := filepath.Join(dir, "hellpot.json")

	known := `{"time":"2026-01-15T10:30:00Z","src":"10.0.0.1:1234","path":"/test","method":"GET","user_agent":"test","bytes_sent":100,"duration_ms":5000,"status":"tarpit"}` + "\n"
	os.WriteFile(logPath, []byte(known), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "hellpot",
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
