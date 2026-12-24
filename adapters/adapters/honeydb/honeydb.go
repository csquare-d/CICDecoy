package honeydb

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

// HoneyDBAdapter reads HoneyDB JSON logs and emits CI/CDecoy events.
type HoneyDBAdapter struct {
	cfg    Config
	common adapter.Config
	logger *slog.Logger

	eventsEmitted int64
	eventsSkipped int64
	errors        int64
	lastEventTime atomic.Value
}

// Config holds HoneyDB adapter settings.
type Config struct {
	LogPath        string `yaml:"log_path" env:"HONEYDB_LOG_PATH"`
	CheckpointPath string `yaml:"checkpoint_path" env:"HONEYDB_CHECKPOINT_PATH"`
	Backfill       bool   `yaml:"backfill" env:"HONEYDB_BACKFILL"`
}

// DefaultConfig returns sensible defaults for HoneyDB.
func DefaultConfig() Config {
	return Config{
		LogPath: "/var/log/honeydb/honeydb.json",
	}
}

// New creates a new HoneyDBAdapter.
func New(cfg Config, common adapter.Config, logger *slog.Logger) *HoneyDBAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "honeydb"
	}
	return &HoneyDBAdapter{
		cfg:    cfg,
		common: common,
		logger: logger,
	}
}

// Name returns the adapter identifier.
func (a *HoneyDBAdapter) Name() string { return "honeydb" }

// HealthCheck returns nil if the adapter can read its source.
func (a *HoneyDBAdapter) HealthCheck(ctx context.Context) error {
	_, err := os.Stat(a.cfg.LogPath)
	return err
}

// Metrics returns a snapshot of the adapter's internal counters.
func (a *HoneyDBAdapter) Metrics() (emitted, skipped, errors int64, lastEvent time.Time) {
	emitted = atomic.LoadInt64(&a.eventsEmitted)
	skipped = atomic.LoadInt64(&a.eventsSkipped)
	errors = atomic.LoadInt64(&a.errors)
	if v := a.lastEventTime.Load(); v != nil {
		lastEvent = v.(time.Time)
	}
	return
}

// Start tails the HoneyDB JSON log and emits normalized events.
func (a *HoneyDBAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("honeydb adapter starting",
		"log_path", a.cfg.LogPath,
		"decoy_name", a.common.DecoyName,
		"checkpoint_path", a.cfg.CheckpointPath,
		"backfill", a.cfg.Backfill,
	)

	f, err := os.Open(a.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("open honeydb log: %w", err)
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
					a.logger.Warn("failed to translate honeydb event",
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

func (a *HoneyDBAdapter) seekToStart(f *os.File) error {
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
				return fmt.Errorf("stat honeydb log: %w", statErr)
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

func (a *HoneyDBAdapter) checkRotation(current *os.File) (rotated bool, newFile *os.File, err error) {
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

func (a *HoneyDBAdapter) logMetrics() {
	emitted := atomic.LoadInt64(&a.eventsEmitted)
	skipped := atomic.LoadInt64(&a.eventsSkipped)
	errs := atomic.LoadInt64(&a.errors)
	var lastStr string
	if v := a.lastEventTime.Load(); v != nil {
		lastStr = v.(time.Time).Format(time.RFC3339)
	}
	a.logger.Info("honeydb adapter metrics",
		"events_emitted", emitted,
		"events_skipped", skipped,
		"errors", errs,
		"last_event_time", lastStr,
	)
}

type honeydbEvent struct {
	Date        string `json:"date"`
	Time        string `json:"time"`
	Millisecond string `json:"millisecond"`
	Session     string `json:"session"`
	Protocol    string `json:"protocol"`
	Event       string `json:"event"`
	LocalHost   string `json:"local_host"`
	LocalPort   int    `json:"local_port"`
	RemoteHost  string `json:"remote_host"`
	RemotePort  int    `json:"remote_port"`
	Data        string `json:"data"`
	Bytes       int    `json:"bytes"`
	DataHash    string `json:"data_hash"`
}

func (a *HoneyDBAdapter) translate(raw []byte) (*schema.Event, error) {
	var he honeydbEvent
	if err := json.Unmarshal(raw, &he); err != nil {
		return nil, fmt.Errorf("unmarshal honeydb event: %w", err)
	}

	if he.Event == "" && he.Session == "" {
		return nil, nil
	}

	event := schema.NewEvent("honeydb", a.common.DecoyName, a.common.DecoyTier)

	tsStr := he.Date + "T" + he.Time
	if he.Millisecond != "" {
		tsStr += "." + he.Millisecond
	}
	if ts, err := time.Parse("2006-01-02T15:04:05.999", tsStr); err == nil {
		event.Timestamp = ts
	} else if ts, err := time.Parse("2006-01-02T15:04:05", tsStr); err == nil {
		event.Timestamp = ts
	}

	event.SessionID = a.common.SessionPrefix + "-" + he.Session
	event.SourceIP = he.RemoteHost
	event.SourcePort = he.RemotePort
	event.Adapter.OriginalEventID = he.Event

	upperEvent := strings.ToUpper(he.Event)
	switch {
	case upperEvent == "CONNECT":
		event.EventType = "connection"
		event.Severity = "info"
		event.Data = map[string]any{
			"protocol":   he.Protocol,
			"local_host": he.LocalHost,
			"local_port": he.LocalPort,
			"event":      he.Event,
		}
	case upperEvent == "CLOSE" || upperEvent == "DISCONNECT":
		event.EventType = "session.closed"
		event.Severity = "info"
		event.Data = map[string]any{
			"protocol":   he.Protocol,
			"local_host": he.LocalHost,
			"local_port": he.LocalPort,
			"event":      he.Event,
		}
	default:
		if he.Data != "" {
			event.EventType = "command.exec"
			event.Severity = "medium"
			event.Data = map[string]any{
				"protocol":   he.Protocol,
				"local_host": he.LocalHost,
				"local_port": he.LocalPort,
				"event":      he.Event,
				"data":       he.Data,
				"bytes":      he.Bytes,
				"data_hash":  he.DataHash,
			}
		} else {
			event.EventType = "connection"
			event.Severity = "info"
			event.Data = map[string]any{
				"protocol":   he.Protocol,
				"local_host": he.LocalHost,
				"local_port": he.LocalPort,
				"event":      he.Event,
			}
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
