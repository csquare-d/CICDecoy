package dnshoney

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/checkpoint"
	"github.com/cicdecoy/adapters/pkg/schema"
)

func newTestAdapter() *DnsHoneyAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-dns-01",
		DecoyTier:     2,
		SessionPrefix: "dnshoney",
	}, logger)
}

func TestTranslate_NormalQuery(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(dnsHoneyEvent{
		Timestamp:  "2026-01-15T10:30:00Z",
		SrcIP:      "192.168.1.100",
		SrcPort:    45678,
		QueryType:  "A",
		QueryName:  "evil.com",
		QueryClass: "IN",
		Protocol:   "udp",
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
	if event.Data["query_name"] != "evil.com" {
		t.Errorf("Data[query_name] = %v, want %q", event.Data["query_name"], "evil.com")
	}
	if event.Data["protocol"] != "udp" {
		t.Errorf("Data[protocol] = %v, want %q", event.Data["protocol"], "udp")
	}
}

func TestTranslate_AXFR(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(dnsHoneyEvent{
		SrcIP:     "192.168.1.100",
		QueryType: "AXFR",
		QueryName: "target.com",
		Protocol:  "tcp",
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
	if event.Data["technique"] != "zone_transfer" {
		t.Errorf("Data[technique] = %v, want %q", event.Data["technique"], "zone_transfer")
	}
}

func TestTranslate_DNSTunneling(t *testing.T) {
	a := newTestAdapter()

	longSubdomain := strings.Repeat("a", 60) + ".exfil.evil.com"
	raw, _ := json.Marshal(dnsHoneyEvent{
		SrcIP:     "192.168.1.100",
		QueryType: "TXT",
		QueryName: longSubdomain,
		Protocol:  "udp",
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
	if event.Data["technique"] != "dns_tunneling" {
		t.Errorf("Data[technique] = %v, want %q", event.Data["technique"], "dns_tunneling")
	}
}

func TestTranslate_ANYQuery(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(dnsHoneyEvent{
		SrcIP:     "192.168.1.100",
		QueryType: "ANY",
		QueryName: "example.com",
		Protocol:  "udp",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event.EventType != "connection" {
		t.Errorf("EventType = %q, want %q", event.EventType, "connection")
	}
	if event.Severity != "medium" {
		t.Errorf("Severity = %q, want %q", event.Severity, "medium")
	}
	if event.Data["technique"] != "amplification" {
		t.Errorf("Data[technique] = %v, want %q", event.Data["technique"], "amplification")
	}
}

func TestTranslate_AAAAQuery(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(dnsHoneyEvent{
		SrcIP:     "10.0.0.1",
		QueryType: "AAAA",
		QueryName: "example.com",
		Protocol:  "udp",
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

func TestTranslate_EmptyQueryFields(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(dnsHoneyEvent{
		SrcIP: "10.0.0.1",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event != nil {
		t.Fatalf("expected nil event, got %+v", event)
	}
}

func TestTranslate_MalformedJSON(t *testing.T) {
	a := newTestAdapter()
	_, err := a.translate([]byte("not json"))
	if err == nil {
		t.Error("expected error for malformed input")
	}
}

func TestIsTunnelingCandidate(t *testing.T) {
	tests := []struct {
		name      string
		qtype     string
		queryName string
		expected  bool
	}{
		{"short_txt", "TXT", "example.com", false},
		{"long_txt", "TXT", strings.Repeat("x", 51) + ".evil.com", true},
		{"long_subdomain", "A", strings.Repeat("a", 45) + ".evil.com", true},
		{"normal_a", "A", "www.example.com", false},
		{"normal_subdomain", "A", "sub.domain.example.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isTunnelingCandidate(tt.qtype, tt.queryName)
			if got != tt.expected {
				t.Errorf("isTunnelingCandidate(%q, %q) = %v, want %v", tt.qtype, tt.queryName, got, tt.expected)
			}
		})
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "dnshoney" {
		t.Errorf("Name() = %q, want %q", a.Name(), "dnshoney")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/dnshoney.json"}, adapter.Config{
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
	if cfg.LogPath != "/var/log/dnshoney/dnshoney.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/dnshoney/dnshoney.json")
	}
}

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)
	if a.common.SessionPrefix != "dnshoney" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "dnshoney")
	}
}

func TestTranslate_NATSSubject(t *testing.T) {
	a := newTestAdapter()

	raw, _ := json.Marshal(dnsHoneyEvent{
		SrcIP:     "10.0.0.1",
		QueryType: "AXFR",
		QueryName: "target.com",
	})

	event, err := a.translate(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := "cicdecoy.decoy.events.test-dns-01.command.exec"
	if got := event.NATSSubject(); got != want {
		t.Errorf("NATSSubject() = %q, want %q", got, want)
	}
}

func TestStart_BackfillAndCheckpoint(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dnshoney.json")
	cpPath := filepath.Join(dir, "dnshoney.ckpt")

	line1 := `{"timestamp":"2026-01-15T10:30:00Z","src_ip":"192.168.1.100","src_port":45678,"query_type":"A","query_name":"evil.com","query_class":"IN","protocol":"udp"}` + "\n"
	line2 := `{"timestamp":"2026-01-15T10:30:05Z","src_ip":"192.168.1.100","query_type":"AXFR","query_name":"target.com","protocol":"tcp"}` + "\n"
	os.WriteFile(logPath, []byte(line1+line2), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:        logPath,
		CheckpointPath: cpPath,
		Backfill:       true,
	}, adapter.Config{
		DecoyName:     "test-dns-01",
		DecoyTier:     2,
		SessionPrefix: "dnshoney",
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
	if received[0].Severity != "info" {
		t.Errorf("event[0].Severity = %q, want %q", received[0].Severity, "info")
	}
	if received[1].Severity != "high" {
		t.Errorf("event[1].Severity = %q, want %q", received[1].Severity, "high")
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
