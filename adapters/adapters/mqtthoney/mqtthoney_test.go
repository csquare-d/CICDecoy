package mqtthoney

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

func newTestAdapter() *MQTTHoneyAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-mqtt-01",
		DecoyTier:     2,
		SessionPrefix: "mqtthoney",
	}, logger)
}

func TestTranslate_Connect(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(mqttHoneyEvent{
		Timestamp: "2026-01-15T10:30:00Z",
		SrcIP:     "192.168.1.100",
		SrcPort:   45678,
		Event:     "connect",
		ClientID:  "attacker-001",
		Username:  "admin",
		Password:  "password",
	})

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
	if event.Severity != "medium" {
		t.Errorf("Severity = %q, want %q", event.Severity, "medium")
	}
	if event.SourceIP != "192.168.1.100" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "192.168.1.100")
	}
	if event.Data["username"] != "admin" {
		t.Errorf("Data[username] = %v, want %q", event.Data["username"], "admin")
	}
	if event.Data["client_id"] != "attacker-001" {
		t.Errorf("Data[client_id] = %v, want %q", event.Data["client_id"], "attacker-001")
	}
}

func TestTranslate_SubscribeWildcard(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		topic        string
		wantSeverity string
	}{
		{"hash_wildcard", "#", "high"},
		{"plus_wildcard", "+", "high"},
		{"trailing_hash", "devices/#", "high"},
		{"trailing_plus", "devices/+", "high"},
		{"specific_topic", "devices/sensor1/temp", "medium"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(mqttHoneyEvent{
				Event:    "subscribe",
				ClientID: "attacker-001",
				Topic:    tt.topic,
				SrcIP:    "10.0.0.1",
			})
			event, err := a.translate(raw)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if event.EventType != "command.exec" {
				t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
			}
			if event.Severity != tt.wantSeverity {
				t.Errorf("Severity = %q, want %q for topic %q", event.Severity, tt.wantSeverity, tt.topic)
			}
		})
	}
}

func TestTranslate_Publish(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		topic        string
		wantSeverity string
	}{
		{"command_topic", "device/command", "high"},
		{"control_topic", "system/control/reboot", "high"},
		{"firmware_topic", "ota/firmware/update", "high"},
		{"telemetry_topic", "sensor/temperature", "medium"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(mqttHoneyEvent{
				Event:    "publish",
				ClientID: "attacker-001",
				Topic:    tt.topic,
				Payload:  "reboot",
				SrcIP:    "10.0.0.1",
			})
			event, err := a.translate(raw)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if event.EventType != "command.exec" {
				t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
			}
			if event.Severity != tt.wantSeverity {
				t.Errorf("Severity = %q, want %q for topic %q", event.Severity, tt.wantSeverity, tt.topic)
			}
		})
	}
}

func TestTranslate_Disconnect(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(mqttHoneyEvent{
		Event:    "disconnect",
		ClientID: "attacker-001",
		SrcIP:    "10.0.0.1",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "session.closed" {
		t.Errorf("EventType = %q, want %q", event.EventType, "session.closed")
	}
	if event.Severity != "info" {
		t.Errorf("Severity = %q, want %q", event.Severity, "info")
	}
}

func TestTranslate_EmptyEvent(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(mqttHoneyEvent{
		SrcIP: "10.0.0.1",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event != nil {
		t.Fatalf("expected nil event for empty event, got %+v", event)
	}
}

func TestTranslate_UnknownEvent(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(mqttHoneyEvent{
		Event:    "pingreq",
		ClientID: "client-001",
		SrcIP:    "10.0.0.1",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "connection" {
		t.Errorf("EventType = %q, want %q", event.EventType, "connection")
	}
	if event.Severity != "info" {
		t.Errorf("Severity = %q, want %q", event.Severity, "info")
	}
}

func TestTranslate_MalformedJSON(t *testing.T) {
	a := newTestAdapter()
	_, err := a.translate([]byte("not json"))
	if err == nil {
		t.Error("expected error for malformed input")
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "mqtthoney" {
		t.Errorf("Name() = %q, want %q", a.Name(), "mqtthoney")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/mqtthoney.json"}, adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	err := a.HealthCheck(context.Background())
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/mqtthoney/mqtthoney.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/mqtthoney/mqtthoney.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	if a.common.SessionPrefix != "mqtthoney" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "mqtthoney")
	}
}

func TestTranslate_NATSSubject(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(mqttHoneyEvent{
		Event:    "connect",
		ClientID: "client-001",
		Username: "admin",
		SrcIP:    "10.0.0.1",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := "cicdecoy.decoy.events.test-mqtt-01.auth.attempt"
	if got := event.NATSSubject(); got != want {
		t.Errorf("NATSSubject() = %q, want %q", got, want)
	}
}

func TestStart_BackfillAndCheckpoint(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "mqtthoney.json")
	cpPath := filepath.Join(dir, "mqtthoney.ckpt")

	line1 := `{"timestamp":"2026-01-15T10:30:00Z","src_ip":"192.168.1.100","src_port":45678,"event":"connect","client_id":"attacker-001","username":"admin","password":"password"}` + "\n"
	line2 := `{"timestamp":"2026-01-15T10:30:05Z","src_ip":"192.168.1.100","event":"subscribe","client_id":"attacker-001","topic":"#"}` + "\n"
	line3 := `{"timestamp":"2026-01-15T10:30:10Z","src_ip":"192.168.1.100","event":"publish","client_id":"attacker-001","topic":"device/command","payload":"reboot","qos":0}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2+line3), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       true,
	}, adapter.Config{
		DecoyName:     "test-mqtt-01",
		DecoyTier:     2,
		SessionPrefix: "mqtthoney",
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
	for i := 0; i < 3; i++ {
		select {
		case e := <-events:
			received = append(received, e)
		case <-timeout:
			t.Fatalf("timed out waiting for events, got %d", len(received))
		}
	}
	cancel()
	<-done

	if len(received) != 3 {
		t.Fatalf("got %d events, want 3", len(received))
	}
	if received[0].EventType != "auth.attempt" {
		t.Errorf("event[0].EventType = %q, want %q", received[0].EventType, "auth.attempt")
	}
	if received[1].EventType != "command.exec" {
		t.Errorf("event[1].EventType = %q, want %q", received[1].EventType, "command.exec")
	}
	if received[1].Severity != "high" {
		t.Errorf("event[1].Severity = %q, want %q", received[1].Severity, "high")
	}
	if received[2].EventType != "command.exec" {
		t.Errorf("event[2].EventType = %q, want %q", received[2].EventType, "command.exec")
	}
	if received[2].Severity != "high" {
		t.Errorf("event[2].Severity = %q, want %q", received[2].Severity, "high")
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
}

func TestClassifySubscribeSeverity(t *testing.T) {
	tests := []struct {
		name     string
		topic    string
		expected string
	}{
		{"hash_wildcard", "#", "high"},
		{"plus_wildcard", "+", "high"},
		{"trailing_hash", "devices/#", "high"},
		{"trailing_plus", "sensors/+", "high"},
		{"specific", "home/temperature", "medium"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifySubscribeSeverity(tt.topic)
			if got != tt.expected {
				t.Errorf("classifySubscribeSeverity(%q) = %q, want %q", tt.topic, got, tt.expected)
			}
		})
	}
}

func TestClassifyPublishSeverity(t *testing.T) {
	tests := []struct {
		name     string
		topic    string
		expected string
	}{
		{"command_topic", "device/command", "high"},
		{"control_topic", "system/control/reboot", "high"},
		{"firmware_topic", "ota/firmware", "high"},
		{"telemetry", "sensor/temp", "medium"},
		{"status", "device/status", "medium"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyPublishSeverity(tt.topic)
			if got != tt.expected {
				t.Errorf("classifyPublishSeverity(%q) = %q, want %q", tt.topic, got, tt.expected)
			}
		})
	}
}
