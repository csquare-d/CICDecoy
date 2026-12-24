package endlessh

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

func newTestAdapter() *EndlesshAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-tarpit-01",
		DecoyTier:     1,
		SessionPrefix: "endlessh",
	}, logger)
}

func TestTranslate_Accept(t *testing.T) {
	a := newTestAdapter()

	raw := `{"time":1705312200.123,"event":"ACCEPT","ip":"192.168.1.100","port":45678}`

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
	if event.SourceIP != "192.168.1.100" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "192.168.1.100")
	}
	if event.SourcePort != 45678 {
		t.Errorf("SourcePort = %d, want %d", event.SourcePort, 45678)
	}
	if event.Source.Decoy != "test-tarpit-01" {
		t.Errorf("Source.Decoy = %q, want %q", event.Source.Decoy, "test-tarpit-01")
	}
	if event.Adapter.OriginalEventID != "ACCEPT" {
		t.Errorf("Adapter.OriginalEventID = %q, want %q", event.Adapter.OriginalEventID, "ACCEPT")
	}
	if event.Data["protocol"] != "ssh" {
		t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], "ssh")
	}
	if event.Data["action"] != "accept" {
		t.Errorf("Data[action] = %v, want %q", event.Data["action"], "accept")
	}
	if event.Timestamp.Year() != 2024 {
		t.Errorf("Timestamp year = %d, want 2024", event.Timestamp.Year())
	}
}

func TestTranslate_Close(t *testing.T) {
	a := newTestAdapter()

	raw := `{"time":1705312260.456,"event":"CLOSE","ip":"192.168.1.100","port":45678,"fd":5,"duration":60.333,"bytes":1234}`

	event, err := a.translate([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "session.closed" {
		t.Errorf("EventType = %q, want %q", event.EventType, "session.closed")
	}
	if event.Severity != "medium" {
		t.Errorf("Severity = %q, want %q", event.Severity, "medium")
	}
	if event.Data["duration"] != 60.333 {
		t.Errorf("Data[duration] = %v, want %v", event.Data["duration"], 60.333)
	}
	if event.Data["bytes_sent"] != int64(1234) {
		t.Errorf("Data[bytes_sent] = %v (%T), want %v", event.Data["bytes_sent"], event.Data["bytes_sent"], int64(1234))
	}
	if event.Data["fd"] != 5 {
		t.Errorf("Data[fd] = %v, want %v", event.Data["fd"], 5)
	}
	if event.Data["action"] != "close" {
		t.Errorf("Data[action] = %v, want %q", event.Data["action"], "close")
	}
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        endlesshEvent
		wantType     string
		wantSeverity string
		wantNil      bool
	}{
		{
			name:         "accept",
			input:        endlesshEvent{Time: 1705312200.0, Event: "ACCEPT", IP: "10.0.0.1", Port: 1234},
			wantType:     "connection",
			wantSeverity: "info",
		},
		{
			name:         "close_short",
			input:        endlesshEvent{Time: 1705312200.0, Event: "CLOSE", IP: "10.0.0.1", Port: 1234, Duration: 5.0, Bytes: 100},
			wantType:     "session.closed",
			wantSeverity: "info",
		},
		{
			name:         "close_medium_duration",
			input:        endlesshEvent{Time: 1705312200.0, Event: "CLOSE", IP: "10.0.0.1", Port: 1234, Duration: 120.0, Bytes: 500},
			wantType:     "session.closed",
			wantSeverity: "medium",
		},
		{
			name:         "close_high_duration",
			input:        endlesshEvent{Time: 1705312200.0, Event: "CLOSE", IP: "10.0.0.1", Port: 1234, Duration: 900.0, Bytes: 2000},
			wantType:     "session.closed",
			wantSeverity: "high",
		},
		{
			name:         "close_critical_duration",
			input:        endlesshEvent{Time: 1705312200.0, Event: "CLOSE", IP: "10.0.0.1", Port: 1234, Duration: 7200.0, Bytes: 50000},
			wantType:     "session.closed",
			wantSeverity: "critical",
		},
		{
			name:    "unknown_event",
			input:   endlesshEvent{Time: 1705312200.0, Event: "UNKNOWN", IP: "10.0.0.1", Port: 1234},
			wantNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(tt.input)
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
			if event.Adapter.Name != "endlessh" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "endlessh")
			}
			if event.Version != "1.0" {
				t.Errorf("Version = %q, want %q", event.Version, "1.0")
			}
		})
	}
}

func TestTranslate_TimestampParsing(t *testing.T) {
	a := newTestAdapter()

	raw := `{"time":1705312200.5,"event":"ACCEPT","ip":"10.0.0.1","port":1234}`
	event, err := a.translate([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.Timestamp.Year() != 2024 {
		t.Errorf("Timestamp.Year = %d, want 2024", event.Timestamp.Year())
	}
	if event.Timestamp.Month() != time.January {
		t.Errorf("Timestamp.Month = %v, want January", event.Timestamp.Month())
	}
}

func TestClassifyDurationSeverity(t *testing.T) {
	tests := []struct {
		name     string
		duration float64
		want     string
	}{
		{"zero", 0, "info"},
		{"short", 10.5, "info"},
		{"just_under_minute", 59.9, "info"},
		{"one_minute", 60.0, "medium"},
		{"five_minutes", 300.0, "medium"},
		{"ten_minutes", 600.0, "high"},
		{"thirty_minutes", 1800.0, "high"},
		{"one_hour", 3600.0, "critical"},
		{"two_hours", 7200.0, "critical"},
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

func TestTranslate_MalformedJSON(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name  string
		input string
	}{
		{"empty_string", ""},
		{"not_json", "this is not json"},
		{"partial_json", `{"time": 123`},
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
		eventType   string
		wantSubject string
	}{
		{"accept", "ACCEPT", "cicdecoy.decoy.events.test-tarpit-01.connection"},
		{"close", "CLOSE", "cicdecoy.decoy.events.test-tarpit-01.session.closed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ee := endlesshEvent{Time: 1705312200.0, Event: tt.eventType, IP: "10.0.0.1", Port: 1234, Duration: 60.0, Bytes: 100}
			raw, _ := json.Marshal(ee)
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
	if a.Name() != "endlessh" {
		t.Errorf("Name() = %q, want %q", a.Name(), "endlessh")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/endlessh/endlessh.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/endlessh/endlessh.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	if a.common.SessionPrefix != "endlessh" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "endlessh")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/path/endlessh.json"}, adapter.Config{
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
	logPath := filepath.Join(dir, "endlessh.json")
	cpPath := filepath.Join(dir, "endlessh.ckpt")

	line1 := `{"time":1705312200.0,"event":"ACCEPT","ip":"10.0.0.1","port":1234}` + "\n"
	line2 := `{"time":1705312260.0,"event":"CLOSE","ip":"10.0.0.1","port":1234,"fd":5,"duration":60.0,"bytes":500}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "endlessh",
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
	if received[0].EventType != "connection" {
		t.Errorf("event[0].EventType = %q, want %q", received[0].EventType, "connection")
	}
	if received[1].EventType != "session.closed" {
		t.Errorf("event[1].EventType = %q, want %q", received[1].EventType, "session.closed")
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

	line3 := `{"time":1705312320.0,"event":"ACCEPT","ip":"10.0.0.2","port":5678}` + "\n"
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
		SessionPrefix: "endlessh",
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
		if e.SourceIP != "10.0.0.2" {
			t.Errorf("resumed event IP = %q, want %q", e.SourceIP, "10.0.0.2")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resumed event")
	}
	cancel2()
	<-done2
}

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "endlessh.json")

	line := `{"time":1705312200.0,"event":"ACCEPT","ip":"10.0.0.1","port":1234}` + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "endlessh",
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

func TestStart_E2E_RealisticLogLines(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "endlessh.json")

	lines := []string{
		`{"time":1705312200.000,"event":"ACCEPT","ip":"203.0.113.10","port":50000}`,
		`{"time":1705312201.000,"event":"ACCEPT","ip":"198.51.100.20","port":51000}`,
		`{"time":1705312260.000,"event":"CLOSE","ip":"203.0.113.10","port":50000,"fd":3,"duration":60.0,"bytes":1500}`,
		`{"time":1705312300.000,"event":"ACCEPT","ip":"185.220.101.1","port":52000}`,
		`{"time":1705312500.000,"event":"CLOSE","ip":"198.51.100.20","port":51000,"fd":4,"duration":299.0,"bytes":7500}`,
		`{"time":1705316100.000,"event":"CLOSE","ip":"185.220.101.1","port":52000,"fd":5,"duration":3800.0,"bytes":95000}`,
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
		DecoyName:     "prod-tarpit",
		DecoyTier:     1,
		SessionPrefix: "endlessh",
	}, logger)

	events := make(chan schema.Event, 20)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	expectedTypes := []string{
		"connection",
		"connection",
		"session.closed",
		"connection",
		"session.closed",
		"session.closed",
	}
	expectedSeverities := []string{
		"info",
		"info",
		"medium",
		"info",
		"medium",
		"critical",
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

	for i := range expectedTypes {
		if received[i].EventType != expectedTypes[i] {
			t.Errorf("event[%d].EventType = %q, want %q", i, received[i].EventType, expectedTypes[i])
		}
		if received[i].Severity != expectedSeverities[i] {
			t.Errorf("event[%d].Severity = %q, want %q", i, received[i].Severity, expectedSeverities[i])
		}
		if received[i].Source.Decoy != "prod-tarpit" {
			t.Errorf("event[%d].Source.Decoy = %q, want %q", i, received[i].Source.Decoy, "prod-tarpit")
		}
		if received[i].Adapter.Name != "endlessh" {
			t.Errorf("event[%d].Adapter.Name = %q, want %q", i, received[i].Adapter.Name, "endlessh")
		}
	}

	lastClose := received[5]
	duration, ok := lastClose.Data["duration"].(float64)
	if !ok || duration != 3800.0 {
		t.Errorf("last close duration = %v, want 3800.0", lastClose.Data["duration"])
	}
	bytesSent, ok := lastClose.Data["bytes_sent"].(int64)
	if !ok || bytesSent != 95000 {
		t.Errorf("last close bytes_sent = %v, want 95000", lastClose.Data["bytes_sent"])
	}
}

func TestMetrics_Counting(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "endlessh.json")

	known := `{"time":1705312200.0,"event":"ACCEPT","ip":"10.0.0.1","port":1234}` + "\n"
	unknown := `{"time":1705312200.0,"event":"UNKNOWN","ip":"10.0.0.1","port":1234}` + "\n"
	os.WriteFile(logPath, []byte(known+unknown), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "endlessh",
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
