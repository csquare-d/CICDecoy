package wordpot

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

// WordpotAdapter reads Wordpot JSON logs and emits CI/CDecoy events.
type WordpotAdapter struct {
	cfg    Config
	common adapter.Config
	logger *slog.Logger

	eventsEmitted int64
	eventsSkipped int64
	errors        int64
	lastEventTime atomic.Value
}

// Config holds Wordpot adapter settings.
type Config struct {
	LogPath        string `yaml:"log_path" env:"WORDPOT_LOG_PATH"`
	CheckpointPath string `yaml:"checkpoint_path" env:"WORDPOT_CHECKPOINT_PATH"`
	Backfill       bool   `yaml:"backfill" env:"WORDPOT_BACKFILL"`
}

// DefaultConfig returns sensible defaults for Wordpot.
func DefaultConfig() Config {
	return Config{
		LogPath: "/var/log/wordpot/wordpot.json",
	}
}

// New creates a new WordpotAdapter.
func New(cfg Config, common adapter.Config, logger *slog.Logger) *WordpotAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "wordpot"
	}
	return &WordpotAdapter{
		cfg:    cfg,
		common: common,
		logger: logger,
	}
}

// Name returns the adapter identifier.
func (a *WordpotAdapter) Name() string { return "wordpot" }

// HealthCheck returns nil if the adapter can read its source.
func (a *WordpotAdapter) HealthCheck(ctx context.Context) error {
	_, err := os.Stat(a.cfg.LogPath)
	return err
}

// Metrics returns a snapshot of the adapter's internal counters.
func (a *WordpotAdapter) Metrics() (emitted, skipped, errors int64, lastEvent time.Time) {
	emitted = atomic.LoadInt64(&a.eventsEmitted)
	skipped = atomic.LoadInt64(&a.eventsSkipped)
	errors = atomic.LoadInt64(&a.errors)
	if v := a.lastEventTime.Load(); v != nil {
		lastEvent = v.(time.Time)
	}
	return
}

// Start tails the Wordpot JSON log and emits normalized events.
func (a *WordpotAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("wordpot adapter starting",
		"log_path", a.cfg.LogPath,
		"decoy_name", a.common.DecoyName,
		"checkpoint_path", a.cfg.CheckpointPath,
		"backfill", a.cfg.Backfill,
	)

	f, err := os.Open(a.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("open wordpot log: %w", err)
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
					a.logger.Warn("failed to translate wordpot event",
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

func (a *WordpotAdapter) seekToStart(f *os.File) error {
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
				return fmt.Errorf("stat wordpot log: %w", statErr)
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

func (a *WordpotAdapter) checkRotation(current *os.File) (rotated bool, newFile *os.File, err error) {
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

func (a *WordpotAdapter) logMetrics() {
	emitted := atomic.LoadInt64(&a.eventsEmitted)
	skipped := atomic.LoadInt64(&a.eventsSkipped)
	errs := atomic.LoadInt64(&a.errors)
	var lastStr string
	if v := a.lastEventTime.Load(); v != nil {
		lastStr = v.(time.Time).Format(time.RFC3339)
	}
	a.logger.Info("wordpot adapter metrics",
		"events_emitted", emitted,
		"events_skipped", skipped,
		"errors", errs,
		"last_event_time", lastStr,
	)
}

type wordpotEvent struct {
	Timestamp string         `json:"timestamp"`
	SrcIP     string         `json:"src_ip"`
	Method    string         `json:"method"`
	Path      string         `json:"path"`
	UserAgent string         `json:"user_agent"`
	PostData  map[string]any `json:"post_data"`
	Status    int            `json:"status"`
}

func (a *WordpotAdapter) translate(raw []byte) (*schema.Event, error) {
	var we wordpotEvent
	if err := json.Unmarshal(raw, &we); err != nil {
		return nil, fmt.Errorf("unmarshal wordpot event: %w", err)
	}

	if we.Path == "" && we.Method == "" {
		return nil, nil
	}

	event := schema.NewEvent("wordpot", a.common.DecoyName, a.common.DecoyTier)

	if ts, err := time.Parse("2006-01-02T15:04:05", we.Timestamp); err == nil {
		event.Timestamp = ts
	}

	event.SessionID = a.common.SessionPrefix + "-" + we.SrcIP
	event.SourceIP = we.SrcIP
	event.Adapter.OriginalEventID = we.Method + " " + we.Path

	lowerPath := strings.ToLower(we.Path)
	upperMethod := strings.ToUpper(we.Method)

	switch {
	case strings.Contains(lowerPath, "/wp-login.php") && upperMethod == "POST":
		event.EventType = "auth.attempt"
		event.Severity = "medium"
		event.Data = map[string]any{
			"method":     we.Method,
			"path":       we.Path,
			"user_agent": we.UserAgent,
			"post_data":  we.PostData,
			"status":     we.Status,
		}
	case strings.Contains(lowerPath, "/xmlrpc.php"):
		event.EventType = "command.exec"
		event.Severity = "high"
		event.Data = map[string]any{
			"method":     we.Method,
			"path":       we.Path,
			"user_agent": we.UserAgent,
			"post_data":  we.PostData,
			"status":     we.Status,
			"brute_force_vector": true,
		}
	case strings.Contains(lowerPath, "/wp-content/plugins/") ||
		strings.Contains(lowerPath, "/wp-content/themes/") ||
		strings.Contains(lowerPath, "/wp-includes/"):
		event.EventType = "command.exec"
		event.Severity = "medium"
		event.Data = map[string]any{
			"method":     we.Method,
			"path":       we.Path,
			"user_agent": we.UserAgent,
			"status":     we.Status,
			"scan_type":  "plugin_theme_enum",
		}
	default:
		event.EventType = "command.exec"
		event.Severity = "info"
		event.Data = map[string]any{
			"method":     we.Method,
			"path":       we.Path,
			"user_agent": we.UserAgent,
			"status":     we.Status,
		}
	}

	return &event, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
