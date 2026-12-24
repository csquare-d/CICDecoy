package elasticpot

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

// ElasticpotAdapter reads Elasticpot JSON logs and emits CI/CDecoy events.
type ElasticpotAdapter struct {
	cfg    Config
	common adapter.Config
	logger *slog.Logger

	eventsEmitted int64
	eventsSkipped int64
	errors        int64
	lastEventTime atomic.Value
}

// Config holds Elasticpot adapter settings.
type Config struct {
	LogPath        string `yaml:"log_path" env:"ELASTICPOT_LOG_PATH"`
	CheckpointPath string `yaml:"checkpoint_path" env:"ELASTICPOT_CHECKPOINT_PATH"`
	Backfill       bool   `yaml:"backfill" env:"ELASTICPOT_BACKFILL"`
}

// DefaultConfig returns sensible defaults for Elasticpot.
func DefaultConfig() Config {
	return Config{
		LogPath: "/var/log/elasticpot/elasticpot.json",
	}
}

// New creates a new ElasticpotAdapter.
func New(cfg Config, common adapter.Config, logger *slog.Logger) *ElasticpotAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "elasticpot"
	}
	return &ElasticpotAdapter{
		cfg:    cfg,
		common: common,
		logger: logger,
	}
}

// Name returns the adapter identifier.
func (a *ElasticpotAdapter) Name() string { return "elasticpot" }

// HealthCheck returns nil if the adapter can read its source.
func (a *ElasticpotAdapter) HealthCheck(ctx context.Context) error {
	_, err := os.Stat(a.cfg.LogPath)
	return err
}

// Metrics returns a snapshot of the adapter's internal counters.
func (a *ElasticpotAdapter) Metrics() (emitted, skipped, errors int64, lastEvent time.Time) {
	emitted = atomic.LoadInt64(&a.eventsEmitted)
	skipped = atomic.LoadInt64(&a.eventsSkipped)
	errors = atomic.LoadInt64(&a.errors)
	if v := a.lastEventTime.Load(); v != nil {
		lastEvent = v.(time.Time)
	}
	return
}

// Start tails the Elasticpot JSON log and emits normalized events.
func (a *ElasticpotAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("elasticpot adapter starting",
		"log_path", a.cfg.LogPath,
		"decoy_name", a.common.DecoyName,
		"checkpoint_path", a.cfg.CheckpointPath,
		"backfill", a.cfg.Backfill,
	)

	f, err := os.Open(a.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("open elasticpot log: %w", err)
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
					a.logger.Warn("failed to translate elasticpot event",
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

func (a *ElasticpotAdapter) seekToStart(f *os.File) error {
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
				return fmt.Errorf("stat elasticpot log: %w", statErr)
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

func (a *ElasticpotAdapter) checkRotation(current *os.File) (rotated bool, newFile *os.File, err error) {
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

func (a *ElasticpotAdapter) logMetrics() {
	emitted := atomic.LoadInt64(&a.eventsEmitted)
	skipped := atomic.LoadInt64(&a.eventsSkipped)
	errs := atomic.LoadInt64(&a.errors)
	var lastStr string
	if v := a.lastEventTime.Load(); v != nil {
		lastStr = v.(time.Time).Format(time.RFC3339)
	}
	a.logger.Info("elasticpot adapter metrics",
		"events_emitted", emitted,
		"events_skipped", skipped,
		"errors", errs,
		"last_event_time", lastStr,
	)
}

type elasticpotEvent struct {
	Timestamp string `json:"timestamp"`
	SrcIP     string `json:"src_ip"`
	SrcPort   int    `json:"src_port"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Query     string `json:"query"`
	UserAgent string `json:"user_agent"`
}

func (a *ElasticpotAdapter) translate(raw []byte) (*schema.Event, error) {
	var ee elasticpotEvent
	if err := json.Unmarshal(raw, &ee); err != nil {
		return nil, fmt.Errorf("unmarshal elasticpot event: %w", err)
	}

	if ee.Path == "" && ee.Method == "" {
		return nil, nil
	}

	event := schema.NewEvent("elasticpot", a.common.DecoyName, a.common.DecoyTier)

	if ts, err := time.Parse("2006-01-02T15:04:05", ee.Timestamp); err == nil {
		event.Timestamp = ts
	}

	event.SessionID = a.common.SessionPrefix + "-" + fmt.Sprintf("%s:%d", ee.SrcIP, ee.SrcPort)
	event.SourceIP = ee.SrcIP
	event.SourcePort = ee.SrcPort
	event.Adapter.OriginalEventID = ee.Method + " " + ee.Path

	event.EventType = "command.exec"
	event.Severity = classifySeverity(ee.Method, ee.Path)
	event.Data = map[string]any{
		"method":     ee.Method,
		"path":       ee.Path,
		"query":      ee.Query,
		"user_agent": ee.UserAgent,
	}

	return &event, nil
}

func classifySeverity(method, path string) string {
	upperMethod := strings.ToUpper(method)
	if upperMethod == "PUT" || upperMethod == "DELETE" {
		return "high"
	}

	lowerPath := strings.ToLower(path)
	reconPaths := []string{"/_cat/", "/_search", "/_cluster/", "/_nodes/", "/_stats", "/_mapping"}
	for _, rp := range reconPaths {
		if strings.Contains(lowerPath, rp) {
			return "medium"
		}
	}

	if strings.Contains(lowerPath, "/_bulk") {
		return "high"
	}

	return "info"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
