package tanner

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

// TannerAdapter reads Tanner's JSON log and emits CI/CDecoy events.
type TannerAdapter struct {
	cfg    Config
	common adapter.Config
	logger *slog.Logger

	eventsEmitted int64
	eventsSkipped int64
	errors        int64
	lastEventTime atomic.Value
}

// Config holds Tanner-specific adapter configuration.
type Config struct {
	LogPath        string `yaml:"log_path" env:"TANNER_LOG_PATH"`
	CheckpointPath string `yaml:"checkpoint_path" env:"TANNER_CHECKPOINT_PATH"`
	Backfill       bool   `yaml:"backfill" env:"TANNER_BACKFILL"`
}

// DefaultConfig returns sensible defaults for the Tanner adapter.
func DefaultConfig() Config {
	return Config{
		LogPath: "/var/log/tanner/tanner.json",
	}
}

// New creates a TannerAdapter with the given configuration.
func New(cfg Config, common adapter.Config, logger *slog.Logger) *TannerAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "tanner"
	}
	return &TannerAdapter{
		cfg:    cfg,
		common: common,
		logger: logger,
	}
}

func (a *TannerAdapter) Name() string { return "tanner" }

// HealthCheck returns nil if the adapter can read from its source.
func (a *TannerAdapter) HealthCheck(ctx context.Context) error {
	_, err := os.Stat(a.cfg.LogPath)
	return err
}

// Metrics returns a snapshot of the adapter's internal counters.
func (a *TannerAdapter) Metrics() (emitted, skipped, errors int64, lastEvent time.Time) {
	emitted = atomic.LoadInt64(&a.eventsEmitted)
	skipped = atomic.LoadInt64(&a.eventsSkipped)
	errors = atomic.LoadInt64(&a.errors)
	if v := a.lastEventTime.Load(); v != nil {
		lastEvent = v.(time.Time)
	}
	return
}

// Start tails the Tanner JSON log and emits normalized events.
func (a *TannerAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("tanner adapter starting",
		"log_path", a.cfg.LogPath,
		"decoy_name", a.common.DecoyName,
		"checkpoint_path", a.cfg.CheckpointPath,
		"backfill", a.cfg.Backfill,
	)

	f, err := os.Open(a.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("open tanner log: %w", err)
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
					a.logger.Warn("failed to translate tanner event",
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

func (a *TannerAdapter) seekToStart(f *os.File) error {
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
				return fmt.Errorf("stat tanner log: %w", statErr)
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

func (a *TannerAdapter) checkRotation(current *os.File) (rotated bool, newFile *os.File, err error) {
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

func (a *TannerAdapter) logMetrics() {
	emitted := atomic.LoadInt64(&a.eventsEmitted)
	skipped := atomic.LoadInt64(&a.eventsSkipped)
	errs := atomic.LoadInt64(&a.errors)
	var lastStr string
	if v := a.lastEventTime.Load(); v != nil {
		lastStr = v.(time.Time).Format(time.RFC3339)
	}
	a.logger.Info("tanner adapter metrics",
		"events_emitted", emitted,
		"events_skipped", skipped,
		"errors", errs,
		"last_event_time", lastStr,
	)
}

type tannerEvent struct {
	Timestamp      string            `json:"timestamp"`
	SessionID      string            `json:"session_id"`
	Peer           tannerPeer        `json:"peer"`
	Path           string            `json:"path"`
	Method         string            `json:"method"`
	Headers        map[string]string `json:"headers"`
	AttackType     string            `json:"attack_type"`
	Classification tannerClass       `json:"classification"`
	ResponseStatus int               `json:"response_status"`
	Cookies        map[string]string `json:"cookies"`
	PostData       map[string]string `json:"post_data"`
}

type tannerPeer struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

type tannerClass struct {
	Type       string  `json:"type"`
	Confidence float64 `json:"confidence"`
}

var sensitiveFiles = []string{
	"/etc/passwd", "/etc/shadow", ".env", "wp-config.php",
	".htaccess", "web.config", "config.php", "database.yml",
	".git/config", "id_rsa", "authorized_keys",
}

func (a *TannerAdapter) translate(raw []byte) (*schema.Event, error) {
	var te tannerEvent
	if err := json.Unmarshal(raw, &te); err != nil {
		return nil, fmt.Errorf("unmarshal tanner event: %w", err)
	}

	event := schema.NewEvent("tanner", a.common.DecoyName, a.common.DecoyTier)

	if ts, err := time.Parse("2006-01-02T15:04:05", te.Timestamp); err == nil {
		event.Timestamp = ts
	}

	event.SessionID = a.common.SessionPrefix + "-" + te.SessionID
	event.SourceIP = te.Peer.IP
	event.SourcePort = te.Peer.Port
	event.Adapter.OriginalEventID = te.SessionID

	if te.Method == "POST" && len(te.PostData) > 0 && hasCredentials(te.PostData) {
		event.EventType = "auth.attempt"
		event.Severity = "medium"
		event.Data = map[string]any{
			"method":    te.Method,
			"path":      te.Path,
			"post_data": mapToAny(te.PostData),
			"headers":   mapToAny(te.Headers),
		}
		return &event, nil
	}

	if te.AttackType != "" {
		event.EventType = "command.exec"
		event.Severity = "high"
		event.Data = map[string]any{
			"attack_type":    te.AttackType,
			"classification": te.Classification.Type,
			"confidence":     te.Classification.Confidence,
			"method":         te.Method,
			"path":           te.Path,
			"post_data":      mapToAny(te.PostData),
			"headers":        mapToAny(te.Headers),
		}
		return &event, nil
	}

	if isSensitiveFilePath(te.Path) {
		event.EventType = "file.access"
		event.Severity = "high"
		event.Data = map[string]any{
			"path":            te.Path,
			"method":          te.Method,
			"response_status": te.ResponseStatus,
			"headers":         mapToAny(te.Headers),
		}
		return &event, nil
	}

	event.EventType = "connection"
	event.Severity = "info"
	event.Data = map[string]any{
		"method":          te.Method,
		"path":            te.Path,
		"response_status": te.ResponseStatus,
		"headers":         mapToAny(te.Headers),
		"protocol":        "http",
	}
	return &event, nil
}

func hasCredentials(postData map[string]string) bool {
	credentialKeys := []string{"username", "password", "user", "pass", "login", "passwd", "email"}
	for k := range postData {
		lower := strings.ToLower(k)
		for _, ck := range credentialKeys {
			if strings.Contains(lower, ck) {
				return true
			}
		}
	}
	return false
}

func isSensitiveFilePath(path string) bool {
	lower := strings.ToLower(path)
	for _, sf := range sensitiveFiles {
		if strings.Contains(lower, sf) {
			return true
		}
	}
	return false
}

func mapToAny(m map[string]string) map[string]any {
	if m == nil {
		return nil
	}
	result := make(map[string]any, len(m))
	for k, v := range m {
		result[k] = v
	}
	return result
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
