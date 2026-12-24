package galah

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

// GalahAdapter reads Galah LLM-powered web honeypot JSON logs and emits CI/CDecoy events.
type GalahAdapter struct {
	cfg    Config
	common adapter.Config
	logger *slog.Logger

	eventsEmitted int64
	eventsSkipped int64
	errors        int64
	lastEventTime atomic.Value
}

// Config holds Galah adapter settings.
type Config struct {
	LogPath        string `yaml:"log_path" env:"GALAH_LOG_PATH"`
	CheckpointPath string `yaml:"checkpoint_path" env:"GALAH_CHECKPOINT_PATH"`
	Backfill       bool   `yaml:"backfill" env:"GALAH_BACKFILL"`
}

// DefaultConfig returns sensible defaults for Galah.
func DefaultConfig() Config {
	return Config{
		LogPath: "/var/log/galah/galah.json",
	}
}

// New creates a GalahAdapter.
func New(cfg Config, common adapter.Config, logger *slog.Logger) *GalahAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "galah"
	}
	return &GalahAdapter{
		cfg:    cfg,
		common: common,
		logger: logger,
	}
}

// Name returns the adapter identifier.
func (a *GalahAdapter) Name() string { return "galah" }

// HealthCheck returns nil if the log file is accessible.
func (a *GalahAdapter) HealthCheck(ctx context.Context) error {
	_, err := os.Stat(a.cfg.LogPath)
	return err
}

// Metrics returns a snapshot of the adapter counters.
func (a *GalahAdapter) Metrics() (emitted, skipped, errors int64, lastEvent time.Time) {
	emitted = atomic.LoadInt64(&a.eventsEmitted)
	skipped = atomic.LoadInt64(&a.eventsSkipped)
	errors = atomic.LoadInt64(&a.errors)
	if v := a.lastEventTime.Load(); v != nil {
		lastEvent = v.(time.Time)
	}
	return
}

// Start tails the Galah JSON log and emits normalized events.
func (a *GalahAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("galah adapter starting",
		"log_path", a.cfg.LogPath,
		"decoy_name", a.common.DecoyName,
		"checkpoint_path", a.cfg.CheckpointPath,
		"backfill", a.cfg.Backfill,
	)

	f, err := os.Open(a.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("open galah log: %w", err)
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
					a.logger.Warn("failed to translate galah event",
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

func (a *GalahAdapter) seekToStart(f *os.File) error {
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
				return fmt.Errorf("stat galah log: %w", statErr)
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

func (a *GalahAdapter) checkRotation(current *os.File) (rotated bool, newFile *os.File, err error) {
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

func (a *GalahAdapter) logMetrics() {
	emitted := atomic.LoadInt64(&a.eventsEmitted)
	skipped := atomic.LoadInt64(&a.eventsSkipped)
	errs := atomic.LoadInt64(&a.errors)
	var lastStr string
	if v := a.lastEventTime.Load(); v != nil {
		lastStr = v.(time.Time).Format(time.RFC3339)
	}
	a.logger.Info("galah adapter metrics",
		"events_emitted", emitted,
		"events_skipped", skipped,
		"errors", errs,
		"last_event_time", lastStr,
	)
}

type galahEvent struct {
	Timestamp      string            `json:"timestamp"`
	SrcIP          string            `json:"src_ip"`
	SrcPort        int               `json:"src_port"`
	Method         string            `json:"method"`
	Path           string            `json:"path"`
	Headers        map[string]string `json:"headers,omitempty"`
	ResponseStatus int               `json:"response_status"`
	LLMModel       string            `json:"llm_model,omitempty"`
	RuleMatched    string            `json:"rule_matched,omitempty"`
	AttackDetected bool              `json:"attack_detected"`
	AttackType     string            `json:"attack_type,omitempty"`
}

func (a *GalahAdapter) translate(raw []byte) (*schema.Event, error) {
	var ge galahEvent
	if err := json.Unmarshal(raw, &ge); err != nil {
		return nil, fmt.Errorf("unmarshal galah event: %w", err)
	}

	event := schema.NewEvent("galah", a.common.DecoyName, a.common.DecoyTier)

	if ts, err := time.Parse(time.RFC3339, ge.Timestamp); err == nil {
		event.Timestamp = ts
	}

	event.SessionID = a.common.SessionPrefix + "-" + ge.SrcIP + "-" + fmt.Sprintf("%d", ge.SrcPort)
	event.SourceIP = ge.SrcIP
	event.SourcePort = ge.SrcPort
	event.Adapter.OriginalEventID = ge.Method + " " + ge.Path

	switch {
	case ge.AttackDetected:
		event.EventType = "command.exec"
		event.Severity = "high"
		event.Data = map[string]any{
			"method":          ge.Method,
			"path":            ge.Path,
			"response_status": ge.ResponseStatus,
			"llm_model":       ge.LLMModel,
			"rule_matched":    ge.RuleMatched,
			"attack_detected": ge.AttackDetected,
			"attack_type":     ge.AttackType,
			"headers":         ge.Headers,
			"protocol":        "http",
		}

	case isLoginPath(ge.Path):
		event.EventType = "auth.attempt"
		event.Severity = "medium"
		event.Data = map[string]any{
			"method":          ge.Method,
			"path":            ge.Path,
			"response_status": ge.ResponseStatus,
			"llm_model":       ge.LLMModel,
			"rule_matched":    ge.RuleMatched,
			"headers":         ge.Headers,
			"protocol":        "http",
		}

	default:
		event.EventType = "connection"
		event.Severity = "info"
		event.Data = map[string]any{
			"method":          ge.Method,
			"path":            ge.Path,
			"response_status": ge.ResponseStatus,
			"llm_model":       ge.LLMModel,
			"rule_matched":    ge.RuleMatched,
			"headers":         ge.Headers,
			"protocol":        "http",
		}
	}

	return &event, nil
}

func isLoginPath(path string) bool {
	lower := strings.ToLower(path)
	loginIndicators := []string{
		"/login", "/signin", "/sign-in", "/auth",
		"/wp-login", "/admin/login", "/user/login",
		"/account/login", "/session",
	}
	for _, indicator := range loginIndicators {
		if strings.Contains(lower, indicator) {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
