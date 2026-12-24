package conpot

import (
	"context"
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

func newTestAdapter() *ConpotAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-ics-01",
		DecoyTier:     3,
		SessionPrefix: "conpot",
	}, logger)
}

// -- Parse each log line pattern --

func TestTranslate_SessionLine(t *testing.T) {
	a := newTestAdapter()

	line := `2026-12-24 05:25:12,134 New s7comm session from 172.18.0.1 (248f28f9-0c0d-42a4-ab8f-f58e66e84244)`
	event, err := a.translate(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "connection" {
		t.Errorf("EventType = %q, want %q", event.EventType, "connection")
	}
	if event.Severity != "high" {
		t.Errorf("Severity = %q, want %q", event.Severity, "high")
	}
	if event.SourceIP != "172.18.0.1" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "172.18.0.1")
	}
	if event.SessionID != "conpot-248f28f9-0c0d-42a4-ab8f-f58e66e84244" {
		t.Errorf("SessionID = %q, want %q", event.SessionID, "conpot-248f28f9-0c0d-42a4-ab8f-f58e66e84244")
	}
	if event.Data["protocol"] != "s7comm" {
		t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], "s7comm")
	}
	if event.Data["action"] != "session_start" {
		t.Errorf("Data[action] = %v, want %q", event.Data["action"], "session_start")
	}
	if event.Adapter.OriginalEventID != "conpot.session.new" {
		t.Errorf("Adapter.OriginalEventID = %q, want %q", event.Adapter.OriginalEventID, "conpot.session.new")
	}
	if event.Source.Decoy != "test-ics-01" {
		t.Errorf("Source.Decoy = %q, want %q", event.Source.Decoy, "test-ics-01")
	}
	if event.Source.Tier != 3 {
		t.Errorf("Source.Tier = %d, want %d", event.Source.Tier, 3)
	}
}

func TestTranslate_ConnectionLine(t *testing.T) {
	a := newTestAdapter()

	line := `2026-12-24 05:25:12,139 New S7 connection from 172.18.0.1:62506. (248f28f9-0c0d-42a4-ab8f-f58e66e84244)`
	event, err := a.translate(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "connection" {
		t.Errorf("EventType = %q, want %q", event.EventType, "connection")
	}
	if event.SourceIP != "172.18.0.1" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "172.18.0.1")
	}
	if event.SourcePort != 62506 {
		t.Errorf("SourcePort = %d, want %d", event.SourcePort, 62506)
	}
	if event.Data["protocol"] != "s7comm" {
		t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], "s7comm")
	}
	if event.Data["action"] != "connection_start" {
		t.Errorf("Data[action] = %v, want %q", event.Data["action"], "connection_start")
	}
}

func TestTranslate_TrafficLine(t *testing.T) {
	a := newTestAdapter()

	line := `2026-12-24 05:25:17,669 FTP traffic to ('127.0.0.1', 34570): {'response': b'200 FTP server ready.\r\n'} (65e23946-aafe-4303-aecd-aef24ee0d317)`
	event, err := a.translate(line)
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
		t.Errorf("Severity = %q, want %q (ftp = info)", event.Severity, "info")
	}
	if event.Data["protocol"] != "ftp" {
		t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], "ftp")
	}
	if event.Data["action"] != "traffic" {
		t.Errorf("Data[action] = %v, want %q", event.Data["action"], "traffic")
	}
	if event.SessionID != "conpot-65e23946-aafe-4303-aecd-aef24ee0d317" {
		t.Errorf("SessionID = %q, want %q", event.SessionID, "conpot-65e23946-aafe-4303-aecd-aef24ee0d317")
	}
}

func TestTranslate_ReceivedLine(t *testing.T) {
	a := newTestAdapter()

	line := `2026-12-24 05:25:17,259 Received COTP Connection Request: dst-ref:0 src-ref:1 dst-tsap:258 src-tsap:256 tpdu-size:10. (248f28f9-0c0d-42a4-ab8f-f58e66e84244)`
	event, err := a.translate(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "command.exec" {
		t.Errorf("EventType = %q, want %q", event.EventType, "command.exec")
	}
	// COTP maps to s7comm -> high severity
	if event.Severity != "high" {
		t.Errorf("Severity = %q, want %q", event.Severity, "high")
	}
	if event.Data["protocol"] != "s7comm" {
		t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], "s7comm")
	}
	if event.Data["action"] != "received" {
		t.Errorf("Data[action] = %v, want %q", event.Data["action"], "received")
	}
}

// -- Extract IP and port correctly --

func TestTranslate_ExtractIPAndPort(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name     string
		line     string
		wantIP   string
		wantPort int
	}{
		{
			name:     "s7_connection",
			line:     `2026-12-24 05:25:12,139 New S7 connection from 192.168.1.50:44312. (248f28f9-0c0d-42a4-ab8f-f58e66e84244)`,
			wantIP:   "192.168.1.50",
			wantPort: 44312,
		},
		{
			name:     "ftp_connection",
			line:     `2026-12-24 05:25:17,666 New FTP connection from 127.0.0.1:34570. (65e23946-aafe-4303-aecd-aef24ee0d317)`,
			wantIP:   "127.0.0.1",
			wantPort: 34570,
		},
		{
			name:     "bacnet_connection",
			line:     `2026-12-24 05:25:55,878 New Bacnet connection from 172.18.0.1:58959. (86b648f6-de93-43f5-a0ee-1083019e51b1)`,
			wantIP:   "172.18.0.1",
			wantPort: 58959,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := a.translate(tt.line)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if event == nil {
				t.Fatal("expected event, got nil")
			}
			if event.SourceIP != tt.wantIP {
				t.Errorf("SourceIP = %q, want %q", event.SourceIP, tt.wantIP)
			}
			if event.SourcePort != tt.wantPort {
				t.Errorf("SourcePort = %d, want %d", event.SourcePort, tt.wantPort)
			}
		})
	}
}

// -- Extract session UUID --

func TestTranslate_ExtractSessionUUID(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name    string
		line    string
		wantSID string
	}{
		{
			name:    "s7_session",
			line:    `2026-12-24 05:25:12,134 New s7comm session from 172.18.0.1 (248f28f9-0c0d-42a4-ab8f-f58e66e84244)`,
			wantSID: "conpot-248f28f9-0c0d-42a4-ab8f-f58e66e84244",
		},
		{
			name:    "ftp_session",
			line:    `2026-12-24 05:25:17,665 New ftp session from 127.0.0.1 (65e23946-aafe-4303-aecd-aef24ee0d317)`,
			wantSID: "conpot-65e23946-aafe-4303-aecd-aef24ee0d317",
		},
		{
			name:    "bacnet_session",
			line:    `2026-12-24 05:25:55,876 New bacnet session from 172.18.0.1 (86b648f6-de93-43f5-a0ee-1083019e51b1)`,
			wantSID: "conpot-86b648f6-de93-43f5-a0ee-1083019e51b1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := a.translate(tt.line)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if event == nil {
				t.Fatal("expected event, got nil")
			}
			if event.SessionID != tt.wantSID {
				t.Errorf("SessionID = %q, want %q", event.SessionID, tt.wantSID)
			}
		})
	}
}

// -- Timestamp parsing --

func TestTranslate_TimestampParsing(t *testing.T) {
	a := newTestAdapter()

	line := `2026-12-24 05:25:12,134 New s7comm session from 172.18.0.1 (248f28f9-0c0d-42a4-ab8f-f58e66e84244)`
	event, err := a.translate(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.Timestamp.Year() != 2026 {
		t.Errorf("Timestamp.Year = %d, want 2026", event.Timestamp.Year())
	}
	if event.Timestamp.Month() != time.December {
		t.Errorf("Timestamp.Month = %v, want December", event.Timestamp.Month())
	}
	if event.Timestamp.Day() != 24 {
		t.Errorf("Timestamp.Day = %d, want 24", event.Timestamp.Day())
	}
	if event.Timestamp.Hour() != 5 {
		t.Errorf("Timestamp.Hour = %d, want 5", event.Timestamp.Hour())
	}
	if event.Timestamp.Minute() != 25 {
		t.Errorf("Timestamp.Minute = %d, want 25", event.Timestamp.Minute())
	}
	if event.Timestamp.Second() != 12 {
		t.Errorf("Timestamp.Second = %d, want 12", event.Timestamp.Second())
	}
}

// -- Protocol mapping --

func TestNormalizeProtocol(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"s7comm", "s7comm"},
		{"S7", "s7comm"},
		{"s7", "s7comm"},
		{"FTP", "ftp"},
		{"ftp", "ftp"},
		{"Bacnet", "bacnet"},
		{"bacnet", "bacnet"},
		{"Modbus", "modbus"},
		{"HTTP", "http"},
		{"SNMP", "snmp"},
		{"IPMI", "ipmi"},
		{"enip", "enip"},
		{"TFTP", "tftp"},
		{"COTP", "s7comm"},
		{"unknown_proto", "unknown_proto"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := normalizeProtocol(tt.input)
			if got != tt.want {
				t.Errorf("normalizeProtocol(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

// -- Severity classification per protocol --

func TestSeverityForProtocol(t *testing.T) {
	tests := []struct {
		protocol string
		want     string
	}{
		{"s7comm", "high"},
		{"modbus", "high"},
		{"bacnet", "medium"},
		{"ipmi", "medium"},
		{"enip", "medium"},
		{"snmp", "medium"},
		{"ftp", "info"},
		{"tftp", "info"},
		{"http", "info"},
		{"unknown", "medium"}, // default for unknown ICS protocols
	}

	for _, tt := range tests {
		t.Run(tt.protocol, func(t *testing.T) {
			got := severityForProtocol(tt.protocol)
			if got != tt.want {
				t.Errorf("severityForProtocol(%q) = %q, want %q", tt.protocol, got, tt.want)
			}
		})
	}
}

// -- Skip exception/traceback lines --

func TestTranslate_SkipErrorLines(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name string
		line string
	}{
		{"exception_line", `2026-12-24 05:25:12,134 Exception in protocol handler (248f28f9-0c0d-42a4-ab8f-f58e66e84244)`},
		{"error_line", `2026-12-24 05:25:12,134 Error processing request from 172.18.0.1`},
		{"traceback_line", `2026-12-24 05:25:12,134 Traceback (most recent call last):`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := a.translate(tt.line)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if event != nil {
				t.Errorf("expected nil event for error line, got %+v", event)
			}
		})
	}
}

// -- Unrecognized lines return nil --

func TestTranslate_UnrecognizedLineReturnsNil(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name string
		line string
	}{
		{"short_line", `2026-12-24 05:25:12,134 `},
		{"random_text", `2026-12-24 05:25:12,134 Some unrecognized log message here`},
		{"too_short", `short`},
		{"empty", ``},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := a.translate(tt.line)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if event != nil {
				t.Errorf("expected nil event for unrecognized line, got %+v", event)
			}
		})
	}
}

// -- Backfill mode --

func TestStart_BackfillMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "conpot.log")

	line := "2026-12-24 05:25:12,134 New s7comm session from 172.18.0.1 (248f28f9-0c0d-42a4-ab8f-f58e66e84244)\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "conpot",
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
	logPath := filepath.Join(dir, "conpot.log")

	line := "2026-12-24 05:25:12,134 New s7comm session from 172.18.0.1 (248f28f9-0c0d-42a4-ab8f-f58e66e84244)\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: false, // should seek to end
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "conpot",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	// Should NOT receive the existing event.
	select {
	case e := <-events:
		t.Fatalf("unexpected event received: %+v", e)
	case <-ctx.Done():
		// Expected: no events
	}
}

// -- Checkpoint support --

func TestStart_CheckpointWriteAndResume(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "conpot.log")
	cpPath := filepath.Join(dir, "conpot.ckpt")

	line1 := "2026-12-24 05:25:12,134 New s7comm session from 172.18.0.1 (248f28f9-0c0d-42a4-ab8f-f58e66e84244)\n"
	line2 := "2026-12-24 05:25:17,665 New ftp session from 127.0.0.1 (65e23946-aafe-4303-aecd-aef24ee0d317)\n"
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
		SessionPrefix: "conpot",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)

	done := make(chan struct{})
	go func() {
		_ = a.Start(ctx, events)
		close(done)
	}()

	// Collect events.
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

	// Now append a third event and restart with checkpoint (not backfill).
	line3 := "2026-12-24 05:25:55,876 New bacnet session from 172.18.0.1 (86b648f6-de93-43f5-a0ee-1083019e51b1)\n"
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(line3)
	f.Close()

	a2 := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       false, // resume from checkpoint
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "conpot",
	}, logger)

	events2 := make(chan schema.Event, 10)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)

	done2 := make(chan struct{})
	go func() {
		_ = a2.Start(ctx2, events2)
		close(done2)
	}()

	// Should only get the third event (resumed past first two).
	select {
	case e := <-events2:
		if e.Data["protocol"] != "bacnet" {
			t.Errorf("resumed event protocol = %v, want %q", e.Data["protocol"], "bacnet")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resumed event")
	}
	cancel2()
	<-done2
}

// -- Constructor and config tests --

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)

	if a.common.SessionPrefix != "conpot" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "conpot")
	}
}

func TestNew_CustomSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "custom",
	}, logger)

	if a.common.SessionPrefix != "custom" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "custom")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/conpot/conpot.log" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/conpot/conpot.log")
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "conpot" {
		t.Errorf("Name() = %q, want %q", a.Name(), "conpot")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/path/conpot.log"}, adapter.Config{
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

// -- Metrics tests --

func TestMetrics_Counting(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "conpot.log")

	// Write a known event and an unrecognized line.
	known := "2026-12-24 05:25:12,134 New s7comm session from 172.18.0.1 (248f28f9-0c0d-42a4-ab8f-f58e66e84244)\n"
	unknown := "2026-12-24 05:25:12,200 Some unrecognized internal message\n"
	os.WriteFile(logPath, []byte(known+unknown), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "conpot",
	}, logger)

	events := make(chan schema.Event, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	// Wait for the known event.
	select {
	case <-events:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out")
	}

	// Give the loop time to process the unrecognized line too.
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

// -- truncate helper --

func TestTruncate(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		n        int
		expected string
	}{
		{"short_string", "hello", 10, "hello"},
		{"exact_length", "hello", 5, "hello"},
		{"truncated", "hello world", 5, "hello..."},
		{"empty", "", 5, ""},
		{"zero_n", "hello", 0, "..."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := truncate(tt.input, tt.n)
			if got != tt.expected {
				t.Errorf("truncate(%q, %d) = %q, want %q", tt.input, tt.n, got, tt.expected)
			}
		})
	}
}

// -- E2E: feed 10 realistic log lines, verify correct events emitted --

func TestE2E_RealisticLogLines(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "conpot.log")

	lines := `2026-12-24 05:25:12,134 New s7comm session from 172.18.0.1 (248f28f9-0c0d-42a4-ab8f-f58e66e84244)
2026-12-24 05:25:12,139 New S7 connection from 172.18.0.1:62506. (248f28f9-0c0d-42a4-ab8f-f58e66e84244)
2026-12-24 05:25:17,259 Received COTP Connection Request: dst-ref:0 src-ref:1 dst-tsap:258 src-tsap:256 tpdu-size:10. (248f28f9-0c0d-42a4-ab8f-f58e66e84244)
2026-12-24 05:25:17,665 New ftp session from 127.0.0.1 (65e23946-aafe-4303-aecd-aef24ee0d317)
2026-12-24 05:25:17,666 New FTP connection from 127.0.0.1:34570. (65e23946-aafe-4303-aecd-aef24ee0d317)
2026-12-24 05:25:17,669 FTP traffic to ('127.0.0.1', 34570): {'response': b'200 FTP server ready.\r\n'} (65e23946-aafe-4303-aecd-aef24ee0d317)
2026-12-24 05:25:55,876 New bacnet session from 172.18.0.1 (86b648f6-de93-43f5-a0ee-1083019e51b1)
2026-12-24 05:25:55,878 New Bacnet connection from 172.18.0.1:58959. (86b648f6-de93-43f5-a0ee-1083019e51b1)
2026-12-24 05:26:01,100 New modbus session from 10.0.0.5 (aaaa1111-bbbb-cccc-dddd-eeeeeeeeeeee)
2026-12-24 05:26:01,105 New Modbus connection from 10.0.0.5:50200. (aaaa1111-bbbb-cccc-dddd-eeeeeeeeeeee)
`

	os.WriteFile(logPath, []byte(lines), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "ics-honeypot-01",
		DecoyTier:     3,
		SessionPrefix: "conpot",
	}, logger)

	events := make(chan schema.Event, 20)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	go func() {
		_ = a.Start(ctx, events)
	}()

	// Collect all 10 events.
	var received []schema.Event
	timeout := time.After(3 * time.Second)
	for i := 0; i < 10; i++ {
		select {
		case e := <-events:
			received = append(received, e)
		case <-timeout:
			t.Fatalf("timed out waiting for events, got %d of 10", len(received))
		}
	}
	cancel()

	if len(received) != 10 {
		t.Fatalf("got %d events, want 10", len(received))
	}

	// Verify event types.
	expectedTypes := []string{
		"connection",   // s7comm session
		"connection",   // S7 connection
		"command.exec", // Received COTP
		"connection",   // ftp session
		"connection",   // FTP connection
		"command.exec", // FTP traffic
		"connection",   // bacnet session
		"connection",   // Bacnet connection
		"connection",   // modbus session
		"connection",   // Modbus connection
	}
	for i, want := range expectedTypes {
		if received[i].EventType != want {
			t.Errorf("event[%d].EventType = %q, want %q", i, received[i].EventType, want)
		}
	}

	// Verify severities.
	expectedSeverities := []string{
		"high",   // s7comm
		"high",   // s7comm
		"high",   // COTP -> s7comm
		"info",   // ftp
		"info",   // ftp
		"info",   // ftp
		"medium", // bacnet
		"medium", // bacnet
		"high",   // modbus
		"high",   // modbus
	}
	for i, want := range expectedSeverities {
		if received[i].Severity != want {
			t.Errorf("event[%d].Severity = %q, want %q (type=%s)", i, received[i].Severity, want, received[i].EventType)
		}
	}

	// Verify all events have correct source info.
	for i, e := range received {
		if e.Source.Decoy != "ics-honeypot-01" {
			t.Errorf("event[%d].Source.Decoy = %q, want %q", i, e.Source.Decoy, "ics-honeypot-01")
		}
		if e.Source.Tier != 3 {
			t.Errorf("event[%d].Source.Tier = %d, want %d", i, e.Source.Tier, 3)
		}
		if e.Adapter.Name != "conpot" {
			t.Errorf("event[%d].Adapter.Name = %q, want %q", i, e.Adapter.Name, "conpot")
		}
		if e.Version != "1.0" {
			t.Errorf("event[%d].Version = %q, want %q", i, e.Version, "1.0")
		}
	}

	// Verify specific IPs.
	if received[0].SourceIP != "172.18.0.1" {
		t.Errorf("event[0].SourceIP = %q, want %q", received[0].SourceIP, "172.18.0.1")
	}
	if received[3].SourceIP != "127.0.0.1" {
		t.Errorf("event[3].SourceIP = %q, want %q", received[3].SourceIP, "127.0.0.1")
	}
	if received[8].SourceIP != "10.0.0.5" {
		t.Errorf("event[8].SourceIP = %q, want %q", received[8].SourceIP, "10.0.0.5")
	}

	// Verify protocols in data.
	expectedProtos := []string{
		"s7comm", "s7comm", "s7comm", // COTP -> s7comm
		"ftp", "ftp", "ftp",
		"bacnet", "bacnet",
		"modbus", "modbus",
	}
	for i, want := range expectedProtos {
		got, ok := received[i].Data["protocol"].(string)
		if !ok {
			t.Errorf("event[%d].Data[protocol] missing or not string", i)
			continue
		}
		if got != want {
			t.Errorf("event[%d].Data[protocol] = %q, want %q", i, got, want)
		}
	}
}

// -- inferProtocol tests --

func TestInferProtocol(t *testing.T) {
	tests := []struct {
		detail string
		want   string
	}{
		{"COTP Connection Request: dst-ref:0", "s7comm"},
		{"S7 Read SZL Request", "s7comm"},
		{"Modbus request from client", "modbus"},
		{"BACnet ReadProperty request", "bacnet"},
		{"IPMI Get Channel Auth", "ipmi"},
		{"SNMP GET request", "snmp"},
		{"HTTP GET /index.html", "http"},
		{"something unrecognized", "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.detail, func(t *testing.T) {
			got := inferProtocol(tt.detail)
			if got != tt.want {
				t.Errorf("inferProtocol(%q) = %q, want %q", tt.detail, got, tt.want)
			}
		})
	}
}

// -- NATS subject integration --

func TestTranslate_NATSSubject(t *testing.T) {
	a := newTestAdapter()

	line := `2026-12-24 05:25:12,134 New s7comm session from 172.18.0.1 (248f28f9-0c0d-42a4-ab8f-f58e66e84244)`
	event, err := a.translate(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}
	want := "cicdecoy.decoy.events.test-ics-01.connection"
	if got := event.NATSSubject(); got != want {
		t.Errorf("NATSSubject() = %q, want %q", got, want)
	}
}

// -- Checkpoint edge case: oversized checkpoint --

func TestSeekToStart_CheckpointExceedsFileSize(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "conpot.log")
	cpPath := filepath.Join(dir, "conpot.ckpt")

	os.WriteFile(logPath, []byte("2026-12-24 05:25:12,134 New s7comm session from 172.18.0.1 (248f28f9-0c0d-42a4-ab8f-f58e66e84244)\n"), 0644)
	checkpoint.Write(cpPath, 999999)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       false,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "conpot",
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
