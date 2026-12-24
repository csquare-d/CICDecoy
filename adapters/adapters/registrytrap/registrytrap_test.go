package registrytrap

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

func newTestAdapter() *RegistryTrapAdapter {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return New(DefaultConfig(), adapter.Config{
		DecoyName:     "test-docker-registry-01",
		DecoyTier:     3,
		SessionPrefix: "registrytrap",
	}, logger)
}

func TestTranslate_PushManifest(t *testing.T) {
	a := newTestAdapter()

	raw := `{"timestamp":"2026-01-15T10:30:10Z","src_ip":"192.168.1.100","method":"PUT","path":"/v2/internal-app/manifests/latest","user_agent":"docker/24.0","action":"push_manifest","repository":"internal-app","tag":"backdoored"}`

	event, err := a.translate([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if event == nil {
		t.Fatal("expected event, got nil")
	}

	if event.EventType != "file.access" {
		t.Errorf("EventType = %q, want %q", event.EventType, "file.access")
	}
	if event.Severity != "critical" {
		t.Errorf("Severity = %q, want %q", event.Severity, "critical")
	}
	if event.SourceIP != "192.168.1.100" {
		t.Errorf("SourceIP = %q, want %q", event.SourceIP, "192.168.1.100")
	}
	if event.Data["repository"] != "internal-app" {
		t.Errorf("Data[repository] = %v, want %q", event.Data["repository"], "internal-app")
	}
	if event.Data["tag"] != "backdoored" {
		t.Errorf("Data[tag] = %v, want %q", event.Data["tag"], "backdoored")
	}
	if event.Data["attack_vector"] != "image_poisoning" {
		t.Errorf("Data[attack_vector] = %v, want %q", event.Data["attack_vector"], "image_poisoning")
	}
}

func TestTranslate_EventTypes(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name         string
		input        registryTrapEvent
		wantType     string
		wantSeverity string
		wantNil      bool
		checkData    map[string]any
	}{
		{
			name: "push_manifest",
			input: registryTrapEvent{
				SrcIP:      "10.0.0.1",
				Method:     "PUT",
				Path:       "/v2/app/manifests/latest",
				UserAgent:  "docker/24.0",
				Action:     "push_manifest",
				Repository: "app",
				Tag:        "backdoored",
			},
			wantType:     "file.access",
			wantSeverity: "critical",
			checkData: map[string]any{
				"access_type":   "push",
				"repository":    "app",
				"tag":           "backdoored",
				"attack_vector": "image_poisoning",
			},
		},
		{
			name: "pull_manifest",
			input: registryTrapEvent{
				SrcIP:      "10.0.0.1",
				Method:     "GET",
				Path:       "/v2/internal-app/manifests/latest",
				UserAgent:  "docker/24.0",
				Action:     "pull_manifest",
				Repository: "internal-app",
				Tag:        "latest",
			},
			wantType:     "file.access",
			wantSeverity: "medium",
			checkData: map[string]any{
				"access_type": "pull",
				"repository":  "internal-app",
				"tag":         "latest",
			},
		},
		{
			name: "list_repos",
			input: registryTrapEvent{
				SrcIP:     "10.0.0.1",
				Method:    "GET",
				Path:      "/v2/_catalog",
				UserAgent: "docker/24.0",
				Action:    "list_repos",
			},
			wantType:     "connection",
			wantSeverity: "info",
			checkData: map[string]any{
				"action":     "list_repos",
				"user_agent": "docker/24.0",
			},
		},
		{
			name: "pull_blob",
			input: registryTrapEvent{
				SrcIP:      "10.0.0.1",
				Method:     "GET",
				Path:       "/v2/internal-app/blobs/sha256:abc123",
				Action:     "pull_blob",
				Repository: "internal-app",
			},
			wantType:     "file.access",
			wantSeverity: "medium",
			checkData: map[string]any{
				"access_type": "pull_blob",
				"repository":  "internal-app",
			},
		},
		{
			name: "token_auth",
			input: registryTrapEvent{
				SrcIP:  "10.0.0.1",
				Method: "GET",
				Path:   "/v2/token",
				Action: "token_auth",
			},
			wantType:     "auth.attempt",
			wantSeverity: "medium",
			checkData: map[string]any{
				"action": "token_auth",
			},
		},
		{
			name: "unknown_action",
			input: registryTrapEvent{
				SrcIP:  "10.0.0.1",
				Action: "internal_health",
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
			if event.Adapter.Name != "registrytrap" {
				t.Errorf("Adapter.Name = %q, want %q", event.Adapter.Name, "registrytrap")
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

func TestTranslate_MalformedJSON(t *testing.T) {
	a := newTestAdapter()

	tests := []struct {
		name  string
		input string
	}{
		{"empty_string", ""},
		{"not_json", "this is not json"},
		{"partial_json", `{"action": "push_manifest"`},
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
		action      string
		wantSubject string
	}{
		{"push_manifest", "push_manifest", "cicdecoy.decoy.events.test-docker-registry-01.file.access"},
		{"pull_manifest", "pull_manifest", "cicdecoy.decoy.events.test-docker-registry-01.file.access"},
		{"list_repos", "list_repos", "cicdecoy.decoy.events.test-docker-registry-01.connection"},
		{"pull_blob", "pull_blob", "cicdecoy.decoy.events.test-docker-registry-01.file.access"},
		{"token_auth", "token_auth", "cicdecoy.decoy.events.test-docker-registry-01.auth.attempt"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(registryTrapEvent{
				SrcIP:  "10.0.0.1",
				Action: tt.action,
			})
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

func TestNew_DefaultSessionPrefix(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(DefaultConfig(), adapter.Config{
		DecoyName: "test",
		DecoyTier: 1,
	}, logger)

	if a.common.SessionPrefix != "registrytrap" {
		t.Errorf("SessionPrefix = %q, want %q", a.common.SessionPrefix, "registrytrap")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.LogPath != "/var/log/registrytrap/registrytrap.json" {
		t.Errorf("LogPath = %q, want %q", cfg.LogPath, "/var/log/registrytrap/registrytrap.json")
	}
}

func TestName(t *testing.T) {
	a := newTestAdapter()
	if a.Name() != "registrytrap" {
		t.Errorf("Name() = %q, want %q", a.Name(), "registrytrap")
	}
}

func TestHealthCheck_NonexistentFile(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{LogPath: "/nonexistent/path/registrytrap.json"}, adapter.Config{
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
	logPath := filepath.Join(dir, "registrytrap.json")
	cpPath := filepath.Join(dir, "registrytrap.ckpt")

	line1 := `{"src_ip":"10.0.0.1","method":"GET","path":"/v2/_catalog","action":"list_repos","user_agent":"docker/24.0"}` + "\n"
	line2 := `{"src_ip":"10.0.0.1","method":"PUT","path":"/v2/app/manifests/latest","action":"push_manifest","repository":"app","tag":"evil","user_agent":"docker/24.0"}` + "\n"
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
		SessionPrefix: "registrytrap",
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

	line3 := `{"src_ip":"10.0.0.1","method":"GET","path":"/v2/app/manifests/latest","action":"pull_manifest","repository":"app","tag":"latest"}` + "\n"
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
		SessionPrefix: "registrytrap",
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

func TestMetrics_Counting(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "registrytrap.json")

	known := `{"src_ip":"10.0.0.1","method":"GET","path":"/v2/_catalog","action":"list_repos"}` + "\n"
	unknown := `{"src_ip":"10.0.0.1","action":"internal_health"}` + "\n"
	os.WriteFile(logPath, []byte(known+unknown), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "registrytrap",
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

func TestStart_LargeJSONLine(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "registrytrap.json")

	longRepo := ""
	for i := 0; i < 100000; i++ {
		longRepo += "A"
	}
	line := fmt.Sprintf(`{"src_ip":"10.0.0.1","method":"GET","path":"/v2/_catalog","action":"list_repos","user_agent":"%s"}`, longRepo) + "\n"
	os.WriteFile(logPath, []byte(line), 0644)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	a := New(Config{
		LogPath:  logPath,
		Backfill: true,
	}, adapter.Config{
		DecoyName:     "test",
		DecoyTier:     1,
		SessionPrefix: "registrytrap",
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
		t.Fatal("timed out: 1MB buffer should handle large lines")
	}
	cancel()
}
