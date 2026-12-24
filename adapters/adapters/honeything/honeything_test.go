package honeything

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

func newTestAdapter() *HoneyThingAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-cpe-01",
		DecoyTier:     2,
		SessionPrefix: "honeything",
	}, logger)
}

func TestTranslate_Inform(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(honeyThingEvent{
		Timestamp:  "2026-01-15T10:30:00Z",
		SrcIP:      "192.168.1.100",
		Method:     "Inform",
		DeviceID:   "00:11:22:33:44:55",
		Parameters: []honeyThingParameter{},
	})

	event, err := a.translate(raw)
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
	if event.Data["device_id"] != "00:11:22:33:44:55" {
		t.Errorf("Data[device_id] = %v, want %q", event.Data["device_id"], "00:11:22:33:44:55")
	}
}

func TestTranslate_SetParameterValues(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(honeyThingEvent{
		SrcIP:  "192.168.1.100",
		Method: "SetParameterValues",
		Parameters: []honeyThingParameter{
			{Name: "Device.X_MIKROTIK_Interface.PPP.1.Username", Value: "hacked"},
		},
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "command.exec" {
		t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
	}
	if event.Severity != "high" {
		t.Errorf("Severity = %q, want %q", event.Severity, "high")
	}
	params, ok := event.Data["parameters"].([]map[string]string)
	if !ok {
		t.Fatal("Data[parameters] is not []map[string]string")
	}
	if len(params) != 1 {
		t.Fatalf("len(params) = %d, want 1", len(params))
	}
	if params[0]["name"] != "Device.X_MIKROTIK_Interface.PPP.1.Username" {
		t.Errorf("params[0][name] = %q", params[0]["name"])
	}
}

func TestTranslate_GetParameterValues(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(honeyThingEvent{
		SrcIP:  "192.168.1.100",
		Method: "GetParameterValues",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "command.exec" {
		t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
	}
	if event.Severity != "medium" {
		t.Errorf("Severity = %q, want %q", event.Severity, "medium")
	}
}

func TestTranslate_Download(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(honeyThingEvent{
		SrcIP:    "192.168.1.100",
		Method:   "Download",
		URL:      "http://evil.com/firmware.bin",
		FileType: "1 Firmware Upgrade Image",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "file.access" {
		t.Errorf("EventType = %q, want %q", event.EventType, "file.access")
	}
	if event.Severity != "critical" {
		t.Errorf("Severity = %q, want %q", event.Severity, "critical")
	}
	if event.Data["url"] != "http://evil.com/firmware.bin" {
		t.Errorf("Data[url] = %v, want %q", event.Data["url"], "http://evil.com/firmware.bin")
	}
	if event.Data["file_type"] != "1 Firmware Upgrade Image" {
		t.Errorf("Data[file_type] = %v, want %q", event.Data["file_type"], "1 Firmware Upgrade Image")
	}
}

func TestTranslate_EmptyMethod(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(honeyThingEvent{
		SrcIP: "10.0.0.1",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event != nil {
		t.Fatalf("expected nil event for empty method, got %+v", event)
	}
}

func TestTranslate_UnknownMethod(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(honeyThingEvent{
		SrcIP:  "10.0.0.1",
		Method: "Reboot",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "command.exec" {
		t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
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
	if a.Name() != "honeything" {
		t.Errorf("Name() = %q, want %q", a.Name(), "honeything")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/honeything.json"}, adapter.Config{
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
	if cfg.LogPath != "/var/log/honeything/honeything.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/honeything/honeything.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	if a.common.SessionPrefix != "honeything" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "honeything")
	}
}

func TestTranslate_NATSSubject(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(honeyThingEvent{
		SrcIP:  "10.0.0.1",
		Method: "Download",
		URL:    "http://evil.com/fw.bin",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := "cicdecoy.decoy.events.test-cpe-01.file.access"
	if got := event.NATSSubject(); got != want {
		t.Errorf("NATSSubject() = %q, want %q", got, want)
	}
}

func TestStart_BackfillAndCheckpoint(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "honeything.json")
	cpPath := filepath.Join(dir, "honeything.ckpt")

	line1 := `{"timestamp":"2026-01-15T10:30:00Z","src_ip":"192.168.1.100","method":"Inform","device_id":"00:11:22:33:44:55","parameters":[]}` + "\n"
	line2 := `{"timestamp":"2026-01-15T10:30:05Z","src_ip":"192.168.1.100","method":"Download","url":"http://evil.com/firmware.bin","file_type":"1 Firmware Upgrade Image"}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       true,
	}, adapter.Config{
		DecoyName:     "test-cpe-01",
		DecoyTier:     2,
		SessionPrefix: "honeything",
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
	if received[1].EventType != "file.access" {
		t.Errorf("event[1].EventType = %q, want %q", received[1].EventType, "file.access")
	}
	if received[1].Severity != "critical" {
		t.Errorf("event[1].Severity = %q, want %q", received[1].Severity, "critical")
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
