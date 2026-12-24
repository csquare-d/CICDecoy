package mailoney

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/checkpoint"
	"github.com/cicdecoy/adapters/pkg/schema"
)

// MailoneyAdapter reads Mailoney's text log and emits CI/CDecoy events.
type MailoneyAdapter struct {
	cfg    Config
	common adapter.Config
	logger *slog.Logger

	eventsEmitted int64
	eventsSkipped int64
	errors        int64
	lastEventTime atomic.Value
}

// Config holds Mailoney-specific adapter configuration.
type Config struct {
	LogPath        string `yaml:"log_path" env:"MAILONEY_LOG_PATH"`
	CheckpointPath string `yaml:"checkpoint_path" env:"MAILONEY_CHECKPOINT_PATH"`
	Backfill       bool   `yaml:"backfill" env:"MAILONEY_BACKFILL"`
}

// DefaultConfig returns sensible defaults for the Mailoney adapter.
func DefaultConfig() Config {
	return Config{
		LogPath: "/var/log/mailoney/mailoney.log",
	}
}

// New creates a MailoneyAdapter with the given configuration.
func New(cfg Config, common adapter.Config, logger *slog.Logger) *MailoneyAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "mailoney"
	}
	return &MailoneyAdapter{
		cfg:    cfg,
		common: common,
		logger: logger,
	}
}

func (a *MailoneyAdapter) Name() string { return "mailoney" }

// HealthCheck returns nil if the adapter can read from its source.
func (a *MailoneyAdapter) HealthCheck(ctx context.Context) error {
	_, err := os.Stat(a.cfg.LogPath)
	return err
}

// Metrics returns a snapshot of the adapter's internal counters.
func (a *MailoneyAdapter) Metrics() (emitted, skipped, errors int64, lastEvent time.Time) {
	emitted = atomic.LoadInt64(&a.eventsEmitted)
	skipped = atomic.LoadInt64(&a.eventsSkipped)
	errors = atomic.LoadInt64(&a.errors)
	if v := a.lastEventTime.Load(); v != nil {
		lastEvent = v.(time.Time)
	}
	return
}

var lineRE = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) - (\d+\.\d+\.\d+\.\d+):(\d+) - (.+)$`)

// Start tails the Mailoney text log and emits normalized events.
func (a *MailoneyAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("mailoney adapter starting",
		"log_path", a.cfg.LogPath,
		"decoy_name", a.common.DecoyName,
		"checkpoint_path", a.cfg.CheckpointPath,
		"backfill", a.cfg.Backfill,
	)

	f, err := os.Open(a.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("open mailoney log: %w", err)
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

				event, err := a.translate(line)
				if err != nil {
					a.logger.Warn("failed to translate mailoney event",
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

func (a *MailoneyAdapter) seekToStart(f *os.File) error {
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
				return fmt.Errorf("stat mailoney log: %w", statErr)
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

func (a *MailoneyAdapter) checkRotation(current *os.File) (rotated bool, newFile *os.File, err error) {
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

func (a *MailoneyAdapter) logMetrics() {
	emitted := atomic.LoadInt64(&a.eventsEmitted)
	skipped := atomic.LoadInt64(&a.eventsSkipped)
	errs := atomic.LoadInt64(&a.errors)
	var lastStr string
	if v := a.lastEventTime.Load(); v != nil {
		lastStr = v.(time.Time).Format(time.RFC3339)
	}
	a.logger.Info("mailoney adapter metrics",
		"events_emitted", emitted,
		"events_skipped", skipped,
		"errors", errs,
		"last_event_time", lastStr,
	)
}

func (a *MailoneyAdapter) translate(line string) (*schema.Event, error) {
	matches := lineRE.FindStringSubmatch(line)
	if matches == nil {
		return nil, fmt.Errorf("line does not match expected format")
	}

	tsStr := matches[1]
	srcIP := matches[2]
	srcPortStr := matches[3]
	command := matches[4]

	srcPort, _ := strconv.Atoi(srcPortStr)

	event := schema.NewEvent("mailoney", a.common.DecoyName, a.common.DecoyTier)

	if ts, err := time.Parse("2006-01-02 15:04:05", tsStr); err == nil {
		event.Timestamp = ts
	}

	event.SessionID = a.common.SessionPrefix + "-" + srcIP + "-" + srcPortStr
	event.SourceIP = srcIP
	event.SourcePort = srcPort
	event.Adapter.OriginalEventID = command

	upper := strings.ToUpper(command)

	switch {
	case strings.HasPrefix(upper, "HELO ") || strings.HasPrefix(upper, "EHLO "):
		event.EventType = "connection"
		event.Severity = "info"
		parts := strings.SplitN(command, " ", 2)
		hostname := ""
		if len(parts) > 1 {
			hostname = parts[1]
		}
		event.Data = map[string]any{
			"smtp_command": parts[0],
			"hostname":     hostname,
			"protocol":     "smtp",
		}

	case strings.HasPrefix(upper, "MAIL FROM:"):
		event.EventType = "command.exec"
		event.Severity = "info"
		sender := extractEmailAddress(command[10:])
		event.Data = map[string]any{
			"smtp_command": "MAIL FROM",
			"sender":       sender,
		}

	case strings.HasPrefix(upper, "RCPT TO:"):
		event.EventType = "command.exec"
		event.Severity = "info"
		recipient := extractEmailAddress(command[8:])
		event.Data = map[string]any{
			"smtp_command": "RCPT TO",
			"recipient":    recipient,
		}

	case strings.HasPrefix(upper, "AUTH "):
		event.EventType = "auth.attempt"
		event.Severity = "medium"
		parts := strings.Fields(command)
		authMethod := ""
		credential := ""
		if len(parts) >= 2 {
			authMethod = parts[1]
		}
		if len(parts) >= 3 {
			decoded, err := base64.StdEncoding.DecodeString(parts[2])
			if err == nil {
				credential = string(decoded)
			} else {
				credential = parts[2]
			}
		}
		event.Data = map[string]any{
			"smtp_command": "AUTH",
			"auth_method":  authMethod,
			"credential":   credential,
		}

	case upper == "DATA":
		event.EventType = "command.exec"
		event.Severity = "medium"
		event.Data = map[string]any{
			"smtp_command": "DATA",
		}

	default:
		return nil, nil
	}

	return &event, nil
}

func extractEmailAddress(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "<") && strings.HasSuffix(s, ">") {
		return s[1 : len(s)-1]
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
