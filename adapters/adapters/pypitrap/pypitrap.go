package pypitrap

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync/atomic"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/checkpoint"
	"github.com/cicdecoy/adapters/pkg/schema"
)

// PyPITrapAdapter reads fake PyPI registry JSON logs and emits CI/CDecoy events.
type PyPITrapAdapter struct {
	cfg    Config
	common adapter.Config
	logger *slog.Logger

	eventsEmitted int64
	eventsSkipped int64
	errors        int64
	lastEventTime atomic.Value
}

// Config holds PyPITrap adapter configuration.
type Config struct {
	LogPath        string `yaml:"log_path" env:"PYPITRAP_LOG_PATH"`
	CheckpointPath string `yaml:"checkpoint_path" env:"PYPITRAP_CHECKPOINT_PATH"`
	Backfill       bool   `yaml:"backfill" env:"PYPITRAP_BACKFILL"`
}

// DefaultConfig returns sensible defaults for PyPITrap.
func DefaultConfig() Config {
	return Config{
		LogPath: "/var/log/pypitrap/pypitrap.json",
	}
}

// New creates a new PyPITrapAdapter.
func New(cfg Config, common adapter.Config, logger *slog.Logger) *PyPITrapAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "pypitrap"
	}
	return &PyPITrapAdapter{
		cfg:    cfg,
		common: common,
		logger: logger,
	}
}

func (a *PyPITrapAdapter) Name() string { return "pypitrap" }

// HealthCheck returns nil if the adapter can read its log source.
func (a *PyPITrapAdapter) HealthCheck(ctx context.Context) error {
	_, err := os.Stat(a.cfg.LogPath)
	return err
}

// Metrics returns a snapshot of the adapter's internal counters.
func (a *PyPITrapAdapter) Metrics() (emitted, skipped, errors int64, lastEvent time.Time) {
	emitted = atomic.LoadInt64(&a.eventsEmitted)
	skipped = atomic.LoadInt64(&a.eventsSkipped)
	errors = atomic.LoadInt64(&a.errors)
	if v := a.lastEventTime.Load(); v != nil {
		lastEvent = v.(time.Time)
	}
	return
}

// Start tails the PyPITrap JSON log and emits normalized events.
func (a *PyPITrapAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("pypitrap adapter starting",
		"log_path", a.cfg.LogPath,
		"decoy_name", a.common.DecoyName,
		"checkpoint_path", a.cfg.CheckpointPath,
		"backfill", a.cfg.Backfill,
	)

	f, err := os.Open(a.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("open pypitrap log: %w", err)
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
					a.logger.Warn("failed to translate pypitrap event",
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

func (a *PyPITrapAdapter) seekToStart(f *os.File) error {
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
				return fmt.Errorf("stat pypitrap log: %w", statErr)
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

func (a *PyPITrapAdapter) checkRotation(current *os.File) (rotated bool, newFile *os.File, err error) {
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

func (a *PyPITrapAdapter) logMetrics() {
	emitted := atomic.LoadInt64(&a.eventsEmitted)
	skipped := atomic.LoadInt64(&a.eventsSkipped)
	errs := atomic.LoadInt64(&a.errors)
	var lastStr string
	if v := a.lastEventTime.Load(); v != nil {
		lastStr = v.(time.Time).Format(time.RFC3339)
	}
	a.logger.Info("pypitrap adapter metrics",
		"events_emitted", emitted,
		"events_skipped", skipped,
		"errors", errs,
		"last_event_time", lastStr,
	)
}

type pypiTrapEvent struct {
	Timestamp   string `json:"timestamp"`
	SrcIP       string `json:"src_ip"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	UserAgent   string `json:"user_agent"`
	Action      string `json:"action"`
	PackageName string `json:"package_name,omitempty"`
	Version     string `json:"version,omitempty"`
	Filename    string `json:"filename,omitempty"`
}

func (a *PyPITrapAdapter) translate(raw []byte) (*schema.Event, error) {
	var pe pypiTrapEvent
	if err := json.Unmarshal(raw, &pe); err != nil {
		return nil, fmt.Errorf("unmarshal pypitrap event: %w", err)
	}

	event := schema.NewEvent("pypitrap", a.common.DecoyName, a.common.DecoyTier)

	if ts, err := time.Parse(time.RFC3339, pe.Timestamp); err == nil {
		event.Timestamp = ts
	}

	event.SessionID = a.common.SessionPrefix + "-" + pe.SrcIP
	event.SourceIP = pe.SrcIP
	event.Adapter.OriginalEventID = pe.Action

	switch pe.Action {
	case "upload":
		event.EventType = "file.access"
		event.Severity = "critical"
		event.Data = map[string]any{
			"access_type":   "upload",
			"package_name":  pe.PackageName,
			"version":       pe.Version,
			"filename":      pe.Filename,
			"method":        pe.Method,
			"path":          pe.Path,
			"user_agent":    pe.UserAgent,
			"attack_vector": "dependency_confusion",
		}

	case "search", "simple":
		event.EventType = "connection"
		event.Severity = "info"
		event.Data = map[string]any{
			"method":     pe.Method,
			"path":       pe.Path,
			"user_agent": pe.UserAgent,
			"action":     pe.Action,
		}

	case "download":
		event.EventType = "file.access"
		event.Severity = "medium"
		event.Data = map[string]any{
			"access_type": "download",
			"method":      pe.Method,
			"path":        pe.Path,
			"user_agent":  pe.UserAgent,
		}

	case "register":
		event.EventType = "auth.attempt"
		event.Severity = "medium"
		event.Data = map[string]any{
			"method":     pe.Method,
			"path":       pe.Path,
			"user_agent": pe.UserAgent,
			"action":     "register",
		}

	default:
		return nil, nil
	}

	return &event, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
