package nosqlpot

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

// NoSQLPotAdapter reads NoSQLPot JSON logs and emits CI/CDecoy events.
type NoSQLPotAdapter struct {
	cfg    Config
	common adapter.Config
	logger *slog.Logger

	eventsEmitted int64
	eventsSkipped int64
	errors        int64
	lastEventTime atomic.Value
}

// Config holds NoSQLPot adapter configuration.
type Config struct {
	LogPath        string `yaml:"log_path" env:"NOSQLPOT_LOG_PATH"`
	CheckpointPath string `yaml:"checkpoint_path" env:"NOSQLPOT_CHECKPOINT_PATH"`
	Backfill       bool   `yaml:"backfill" env:"NOSQLPOT_BACKFILL"`
}

// DefaultConfig returns sensible defaults for NoSQLPot.
func DefaultConfig() Config {
	return Config{
		LogPath: "/var/log/nosqlpot/nosqlpot.json",
	}
}

// New creates a NoSQLPotAdapter.
func New(cfg Config, common adapter.Config, logger *slog.Logger) *NoSQLPotAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "nosqlpot"
	}
	return &NoSQLPotAdapter{
		cfg:    cfg,
		common: common,
		logger: logger,
	}
}

func (a *NoSQLPotAdapter) Name() string { return "nosqlpot" }

// HealthCheck returns nil if the log file is accessible.
func (a *NoSQLPotAdapter) HealthCheck(ctx context.Context) error {
	_, err := os.Stat(a.cfg.LogPath)
	return err
}

// Metrics returns a snapshot of the adapter's internal counters.
func (a *NoSQLPotAdapter) Metrics() (emitted, skipped, errors int64, lastEvent time.Time) {
	emitted = atomic.LoadInt64(&a.eventsEmitted)
	skipped = atomic.LoadInt64(&a.eventsSkipped)
	errors = atomic.LoadInt64(&a.errors)
	if v := a.lastEventTime.Load(); v != nil {
		lastEvent = v.(time.Time)
	}
	return
}

// Start tails the NoSQLPot JSON log and emits normalized events.
func (a *NoSQLPotAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("nosqlpot adapter starting",
		"log_path", a.cfg.LogPath,
		"decoy_name", a.common.DecoyName,
		"checkpoint_path", a.cfg.CheckpointPath,
		"backfill", a.cfg.Backfill,
	)

	f, err := os.Open(a.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("open nosqlpot log: %w", err)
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
					a.logger.Warn("failed to translate nosqlpot event",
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

func (a *NoSQLPotAdapter) seekToStart(f *os.File) error {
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
				return fmt.Errorf("stat nosqlpot log: %w", statErr)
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

func (a *NoSQLPotAdapter) checkRotation(current *os.File) (rotated bool, newFile *os.File, err error) {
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

func (a *NoSQLPotAdapter) logMetrics() {
	emitted := atomic.LoadInt64(&a.eventsEmitted)
	skipped := atomic.LoadInt64(&a.eventsSkipped)
	errs := atomic.LoadInt64(&a.errors)
	var lastStr string
	if v := a.lastEventTime.Load(); v != nil {
		lastStr = v.(time.Time).Format(time.RFC3339)
	}
	a.logger.Info("nosqlpot adapter metrics",
		"events_emitted", emitted,
		"events_skipped", skipped,
		"errors", errs,
		"last_event_time", lastStr,
	)
}

type nosqlpotEvent struct {
	Timestamp    string         `json:"timestamp"`
	SrcIP        string         `json:"src_ip"`
	SrcPort      int            `json:"src_port"`
	Command      string         `json:"command"`
	Database     string         `json:"database"`
	Collection   string         `json:"collection"`
	Query        map[string]any `json:"query"`
	Data         map[string]any `json:"data"`
	AuthAttempt  bool           `json:"auth_attempt"`
}

func (a *NoSQLPotAdapter) translate(raw []byte) (*schema.Event, error) {
	var ne nosqlpotEvent
	if err := json.Unmarshal(raw, &ne); err != nil {
		return nil, fmt.Errorf("unmarshal nosqlpot event: %w", err)
	}

	event := schema.NewEvent("nosqlpot", a.common.DecoyName, a.common.DecoyTier)

	if ts, err := time.Parse(time.RFC3339, ne.Timestamp); err == nil {
		event.Timestamp = ts
	}

	event.SessionID = a.common.SessionPrefix + "-" + ne.SrcIP
	event.SourceIP = ne.SrcIP
	event.SourcePort = ne.SrcPort
	event.Adapter.OriginalEventID = ne.Command

	cmd := strings.ToLower(ne.Command)

	switch {
	case cmd == "authenticate" || cmd == "createuser":
		event.EventType = "auth.attempt"
		event.Severity = "medium"
		event.Data = map[string]any{
			"command":    ne.Command,
			"database":   ne.Database,
			"collection": ne.Collection,
		}

	case cmd == "dropdatabase":
		event.EventType = "command.exec"
		event.Severity = "critical"
		event.Data = map[string]any{
			"command":  ne.Command,
			"database": ne.Database,
		}

	case cmd == "insert" || cmd == "update" || cmd == "delete":
		event.EventType = "command.exec"
		event.Severity = "high"
		event.Data = map[string]any{
			"command":    ne.Command,
			"database":   ne.Database,
			"collection": ne.Collection,
		}
		if ne.Data != nil {
			event.Data["data"] = ne.Data
		}

	case cmd == "find" || cmd == "aggregate":
		event.EventType = "command.exec"
		if isSystemCollection(ne.Collection) {
			event.Severity = "medium"
		} else {
			event.Severity = "info"
		}
		event.Data = map[string]any{
			"command":    ne.Command,
			"database":   ne.Database,
			"collection": ne.Collection,
		}
		if ne.Query != nil {
			event.Data["query"] = ne.Query
		}

	case cmd == "getparametervalues" || cmd == "listdatabases" || cmd == "listcollections":
		event.EventType = "command.exec"
		event.Severity = "medium"
		event.Data = map[string]any{
			"command":  ne.Command,
			"database": ne.Database,
		}

	default:
		if ne.Command == "" {
			return nil, nil
		}
		event.EventType = "command.exec"
		event.Severity = "info"
		event.Data = map[string]any{
			"command":    ne.Command,
			"database":   ne.Database,
			"collection": ne.Collection,
		}
	}

	return &event, nil
}

func isSystemCollection(collection string) bool {
	return strings.HasPrefix(collection, "system.")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
