package whaler

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/checkpoint"
	"github.com/cicdecoy/adapters/pkg/schema"
)

// WhalerAdapter reads Whaler Docker socket honeypot JSON logs and emits CI/CDecoy events.
type WhalerAdapter struct {
	cfg    Config
	common adapter.Config
	logger *slog.Logger

	eventsEmitted int64
	eventsSkipped int64
	errors        int64
	lastEventTime atomic.Value
}

// Config holds Whaler adapter settings.
type Config struct {
	LogPath        string `yaml:"log_path" env:"WHALER_LOG_PATH"`
	CheckpointPath string `yaml:"checkpoint_path" env:"WHALER_CHECKPOINT_PATH"`
	Backfill       bool   `yaml:"backfill" env:"WHALER_BACKFILL"`
}

// DefaultConfig returns sensible defaults for Whaler.
func DefaultConfig() Config {
	return Config{
		LogPath: "/var/log/whaler/whaler.json",
	}
}

// New creates a WhalerAdapter.
func New(cfg Config, common adapter.Config, logger *slog.Logger) *WhalerAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "whaler"
	}
	return &WhalerAdapter{
		cfg:    cfg,
		common: common,
		logger: logger,
	}
}

// Name returns the adapter identifier.
func (a *WhalerAdapter) Name() string { return "whaler" }

// HealthCheck returns nil if the log file is accessible.
func (a *WhalerAdapter) HealthCheck(ctx context.Context) error {
	_, err := os.Stat(a.cfg.LogPath)
	return err
}

// Metrics returns a snapshot of the adapter counters.
func (a *WhalerAdapter) Metrics() (emitted, skipped, errors int64, lastEvent time.Time) {
	emitted = atomic.LoadInt64(&a.eventsEmitted)
	skipped = atomic.LoadInt64(&a.eventsSkipped)
	errors = atomic.LoadInt64(&a.errors)
	if v := a.lastEventTime.Load(); v != nil {
		lastEvent = v.(time.Time)
	}
	return
}

// Start tails the Whaler JSON log and emits normalized events.
func (a *WhalerAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("whaler adapter starting",
		"log_path", a.cfg.LogPath,
		"decoy_name", a.common.DecoyName,
		"checkpoint_path", a.cfg.CheckpointPath,
		"backfill", a.cfg.Backfill,
	)

	f, err := os.Open(a.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("open whaler log: %w", err)
	}
	defer f.Close()

	if err := a.seekToStart(f); err != nil {
		return err
	}

	const maxBuf = 1024 * 1024
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, maxBuf), maxBuf)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			if scanner.Scan() {
				line := scanner.Text()
				if line == "" {
					continue
				}

				event, err := a.translate([]byte(line))
				if err != nil {
					a.logger.Warn("failed to translate whaler event",
						"error", err,
						"line", truncate(line, 200),
					)
					atomic.AddInt64(&a.errors, 1)
					continue
				}
				if event == nil {
					atomic.AddInt64(&a.eventsSkipped, 1)
					continue
				}

				events <- *event

				count := atomic.AddInt64(&a.eventsEmitted, 1)
				a.lastEventTime.Store(time.Now().UTC())

				if a.cfg.CheckpointPath != "" {
					offset, _ := f.Seek(0, io.SeekCurrent)
					if cpErr := checkpoint.Write(a.cfg.CheckpointPath, offset); cpErr != nil {
						a.logger.Warn("failed to write checkpoint", "error", cpErr)
					}
				}

				if count%1000 == 0 {
					a.logMetrics()
				}
			} else {
				rotated, reopened, rotErr := a.checkRotation(f)
				if rotErr != nil {
					a.logger.Warn("rotation check error", "error", rotErr)
				}
				if rotated && reopened != nil {
					f.Close()
					f = reopened
					scanner = bufio.NewScanner(f)
					scanner.Buffer(make([]byte, 0, maxBuf), maxBuf)
					continue
				}

				time.Sleep(100 * time.Millisecond)
			}
		}
	}
}

func (a *WhalerAdapter) seekToStart(f *os.File) error {
	if a.cfg.Backfill {
		a.logger.Info("backfill mode: reading from beginning of file")
		return nil
	}

	if a.cfg.CheckpointPath != "" {
		offset, ok, err := checkpoint.Read(a.cfg.CheckpointPath)
		if err != nil {
			return fmt.Errorf("read checkpoint: %w", err)
		}
		if ok {
			info, statErr := f.Stat()
			if statErr != nil {
				return fmt.Errorf("stat whaler log: %w", statErr)
			}
			if offset > info.Size() {
				a.logger.Warn("checkpoint offset exceeds file size, starting from beginning",
					"checkpoint_offset", offset,
					"file_size", info.Size(),
				)
				return nil
			}

			a.logger.Info("resuming from checkpoint", "offset", offset)
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				return fmt.Errorf("seek to checkpoint: %w", err)
			}
			return nil
		}
		a.logger.Info("no valid checkpoint found, seeking to end of file")
	}

	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("seek to end: %w", err)
	}
	return nil
}

func (a *WhalerAdapter) checkRotation(current *os.File) (rotated bool, newFile *os.File, err error) {
	currentInfo, err := current.Stat()
	if err != nil {
		return false, nil, fmt.Errorf("stat current file: %w", err)
	}

	diskInfo, err := os.Stat(a.cfg.LogPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil, nil
		}
		return false, nil, fmt.Errorf("stat log path: %w", err)
	}

	curPos, _ := current.Seek(0, io.SeekCurrent)

	if !os.SameFile(currentInfo, diskInfo) || diskInfo.Size() < curPos {
		a.logger.Warn("log rotation detected, reopening file",
			"old_size", currentInfo.Size(),
			"new_size", diskInfo.Size(),
			"position", curPos,
		)

		newF, openErr := os.Open(a.cfg.LogPath)
		if openErr != nil {
			return true, nil, fmt.Errorf("reopen rotated log: %w", openErr)
		}

		if a.cfg.CheckpointPath != "" {
			if cpErr := checkpoint.Write(a.cfg.CheckpointPath, 0); cpErr != nil {
				a.logger.Warn("failed to reset checkpoint after rotation", "error", cpErr)
			}
		}

		return true, newF, nil
	}

	return false, nil, nil
}

func (a *WhalerAdapter) logMetrics() {
	emitted := atomic.LoadInt64(&a.eventsEmitted)
	skipped := atomic.LoadInt64(&a.eventsSkipped)
	errs := atomic.LoadInt64(&a.errors)
	var lastStr string
	if v := a.lastEventTime.Load(); v != nil {
		lastStr = v.(time.Time).Format(time.RFC3339)
	}
	a.logger.Info("whaler adapter metrics",
		"events_emitted", emitted,
		"events_skipped", skipped,
		"errors", errs,
		"last_event_time", lastStr,
	)
}

type whalerEvent struct {
	Timestamp    string         `json:"timestamp"`
	SrcIP        string         `json:"src_ip"`
	Method       string         `json:"method"`
	Path         string         `json:"path"`
	Body         map[string]any `json:"body,omitempty"`
	ResponseCode int            `json:"response_code,omitempty"`
}

func (a *WhalerAdapter) translate(raw []byte) (*schema.Event, error) {
	var we whalerEvent
	if err := json.Unmarshal(raw, &we); err != nil {
		return nil, fmt.Errorf("unmarshal whaler event: %w", err)
	}

	event := schema.NewEvent("whaler", a.common.DecoyName, a.common.DecoyTier)

	if ts, err := time.Parse(time.RFC3339, we.Timestamp); err == nil {
		event.Timestamp = ts
	}

	event.SessionID = a.common.SessionPrefix + "-" + we.SrcIP
	event.SourceIP = we.SrcIP
	event.Adapter.OriginalEventID = we.Method + " " + we.Path

	method := strings.ToUpper(we.Method)
	path := we.Path

	switch {
	case method == "DELETE":
		event.EventType = "command.exec"
		event.Severity = "high"
		event.Data = map[string]any{
			"method":        we.Method,
			"path":          path,
			"response_code": we.ResponseCode,
			"action":        "destroy",
			"protocol":      "docker",
		}

	case method == "POST" && strings.Contains(path, "/exec"):
		event.EventType = "command.exec"
		event.Severity = "critical"
		cmd := extractCommand(we.Body)
		event.Data = map[string]any{
			"method":        we.Method,
			"path":          path,
			"response_code": we.ResponseCode,
			"command":       cmd,
			"action":        "exec",
			"protocol":      "docker",
			"body":          we.Body,
		}

	case method == "POST" && strings.Contains(path, "/containers/create"):
		event.EventType = "command.exec"
		event.Severity = "high"
		cmd := extractCommand(we.Body)
		image := extractImage(we.Body)
		event.Data = map[string]any{
			"method":        we.Method,
			"path":          path,
			"response_code": we.ResponseCode,
			"command":       cmd,
			"image":         image,
			"action":        "create",
			"protocol":      "docker",
			"body":          we.Body,
		}

	case method == "GET":
		event.EventType = "connection"
		event.Severity = "info"
		event.Data = map[string]any{
			"method":        we.Method,
			"path":          path,
			"response_code": we.ResponseCode,
			"action":        "recon",
			"protocol":      "docker",
		}

	default:
		event.EventType = "connection"
		event.Severity = "info"
		event.Data = map[string]any{
			"method":        we.Method,
			"path":          path,
			"response_code": we.ResponseCode,
			"protocol":      "docker",
		}
	}

	return &event, nil
}

func extractCommand(body map[string]any) string {
	if body == nil {
		return ""
	}
	cmdRaw, ok := body["Cmd"]
	if !ok {
		return ""
	}
	cmdSlice, ok := cmdRaw.([]any)
	if !ok {
		return fmt.Sprintf("%v", cmdRaw)
	}
	parts := make([]string, 0, len(cmdSlice))
	for _, v := range cmdSlice {
		parts = append(parts, fmt.Sprintf("%v", v))
	}
	return strings.Join(parts, " ")
}

func extractImage(body map[string]any) string {
	if body == nil {
		return ""
	}
	img, ok := body["Image"]
	if !ok {
		return ""
	}
	s, ok := img.(string)
	if !ok {
		return fmt.Sprintf("%v", img)
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
