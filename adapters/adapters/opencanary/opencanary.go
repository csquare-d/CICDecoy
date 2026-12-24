package opencanary

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

type OpenCanaryAdapter struct {
	cfg    Config
	common adapter.Config
	logger *slog.Logger

	eventsEmitted int64
	eventsSkipped int64
	errors        int64
	lastEventTime atomic.Value
}

type Config struct {
	LogPath        string `yaml:"log_path" env:"OPENCANARY_LOG_PATH"`
	CheckpointPath string `yaml:"checkpoint_path" env:"OPENCANARY_CHECKPOINT_PATH"`
	Backfill       bool   `yaml:"backfill" env:"OPENCANARY_BACKFILL"`
}

func DefaultConfig() Config {
	return Config{
		LogPath: "/var/log/opencanary/opencanary.log",
	}
}

func New(cfg Config, common adapter.Config, logger *slog.Logger) *OpenCanaryAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "opencanary"
	}
	return &OpenCanaryAdapter{
		cfg:    cfg,
		common: common,
		logger: logger,
	}
}

func (a *OpenCanaryAdapter) Name() string { return "opencanary" }

func (a *OpenCanaryAdapter) HealthCheck(ctx context.Context) error {
	_, err := os.Stat(a.cfg.LogPath)
	return err
}

func (a *OpenCanaryAdapter) Metrics() (emitted, skipped, errors int64, lastEvent time.Time) {
	emitted = atomic.LoadInt64(&a.eventsEmitted)
	skipped = atomic.LoadInt64(&a.eventsSkipped)
	errors = atomic.LoadInt64(&a.errors)
	if v := a.lastEventTime.Load(); v != nil {
		lastEvent = v.(time.Time)
	}
	return
}

func (a *OpenCanaryAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("opencanary adapter starting",
		"log_path", a.cfg.LogPath,
		"decoy_name", a.common.DecoyName,
		"checkpoint_path", a.cfg.CheckpointPath,
		"backfill", a.cfg.Backfill,
	)

	f, err := os.Open(a.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("open opencanary log: %w", err)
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
					a.logger.Warn("failed to translate opencanary event",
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

func (a *OpenCanaryAdapter) seekToStart(f *os.File) error {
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
				return fmt.Errorf("stat opencanary log: %w", statErr)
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

func (a *OpenCanaryAdapter) checkRotation(current *os.File) (rotated bool, newFile *os.File, err error) {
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

func (a *OpenCanaryAdapter) logMetrics() {
	emitted := atomic.LoadInt64(&a.eventsEmitted)
	skipped := atomic.LoadInt64(&a.eventsSkipped)
	errs := atomic.LoadInt64(&a.errors)
	var lastStr string
	if v := a.lastEventTime.Load(); v != nil {
		lastStr = v.(time.Time).Format(time.RFC3339)
	}
	a.logger.Info("opencanary adapter metrics",
		"events_emitted", emitted,
		"events_skipped", skipped,
		"errors", errs,
		"last_event_time", lastStr,
	)
}

type openCanaryEvent struct {
	DstHost           string         `json:"dst_host"`
	DstPort           int            `json:"dst_port"`
	LocalTime         string         `json:"local_time"`
	LocalTimeAdjusted string         `json:"local_time_adjusted"`
	LogData           map[string]any `json:"logdata"`
	LogType           int            `json:"logtype"`
	NodeID            string         `json:"node_id"`
	SrcHost           string         `json:"src_host"`
	SrcPort           int            `json:"src_port"`
	UTCTime           string         `json:"utc_time"`
}

var logTypeToProtocol = map[int]string{
	1001:  "generic",
	2000:  "ftp",
	3001:  "http",
	3002:  "http",
	4001:  "ssh",
	4002:  "ssh",
	5001:  "smb",
	6001:  "mysql",
	7001:  "rdp",
	8001:  "vnc",
	9001:  "snmp",
	10001: "redis",
	11001: "ntp",
	12001: "tftp",
	13001: "git",
	15001: "mssql",
	99000: "tcp",
}

func (a *OpenCanaryAdapter) translate(raw []byte) (*schema.Event, error) {
	var oc openCanaryEvent
	if err := json.Unmarshal(raw, &oc); err != nil {
		return nil, fmt.Errorf("unmarshal opencanary event: %w", err)
	}

	event := schema.NewEvent("opencanary", a.common.DecoyName, a.common.DecoyTier)

	if ts, err := time.Parse("2006-01-02T15:04:05.999999Z", oc.UTCTime); err == nil {
		event.Timestamp = ts
	} else if ts, err := time.Parse("2006-01-02 15:04:05.999999", oc.LocalTime); err == nil {
		event.Timestamp = ts
	}

	event.SessionID = a.common.SessionPrefix + "-" + oc.NodeID + "-" + fmt.Sprintf("%d", event.Timestamp.UnixNano())
	event.SourceIP = oc.SrcHost
	event.SourcePort = oc.SrcPort
	event.Adapter.OriginalEventID = fmt.Sprintf("%d", oc.LogType)

	protocol := logTypeToProtocol[oc.LogType]
	if protocol == "" {
		protocol = "unknown"
	}

	switch oc.LogType {
	case 4002, 2000, 6001, 7001, 8001, 15001:
		event.EventType = "auth.attempt"
		event.Severity = "medium"
		username, _ := oc.LogData["USERNAME"].(string)
		password, _ := oc.LogData["PASSWORD"].(string)
		event.Data = map[string]any{
			"username":      username,
			"password":      password,
			"password_hash": hashPassword(password),
			"protocol":      protocol,
			"dst_host":      oc.DstHost,
			"dst_port":      oc.DstPort,
		}

	case 3001, 3002:
		event.EventType = "command.exec"
		event.Severity = "info"
		data := map[string]any{
			"protocol": protocol,
			"dst_host": oc.DstHost,
			"dst_port": oc.DstPort,
		}
		if method, ok := oc.LogData["METHOD"].(string); ok {
			data["method"] = method
		}
		if path, ok := oc.LogData["PATH"].(string); ok {
			data["path"] = path
		}
		if ua, ok := oc.LogData["USERAGENT"].(string); ok {
			data["user_agent"] = ua
		}
		if oc.LogType == 3002 {
			event.Severity = "medium"
			if username, ok := oc.LogData["USERNAME"].(string); ok {
				data["username"] = username
			}
			if password, ok := oc.LogData["PASSWORD"].(string); ok {
				data["password"] = password
				data["password_hash"] = hashPassword(password)
			}
		}
		event.Data = data

	case 5001:
		event.EventType = "file.access"
		event.Severity = "medium"
		data := map[string]any{
			"protocol": protocol,
			"dst_host": oc.DstHost,
			"dst_port": oc.DstPort,
		}
		if filename, ok := oc.LogData["FILENAME"].(string); ok {
			data["filename"] = filename
		}
		event.Data = data

	case 10001:
		event.EventType = "command.exec"
		event.Severity = "medium"
		data := map[string]any{
			"protocol": protocol,
			"dst_host": oc.DstHost,
			"dst_port": oc.DstPort,
		}
		if cmd, ok := oc.LogData["CMD"].(string); ok {
			data["command"] = cmd
		}
		event.Data = data

	case 99000:
		event.EventType = "connection"
		event.Severity = "high"
		event.Data = map[string]any{
			"protocol":  protocol,
			"dst_host":  oc.DstHost,
			"dst_port":  oc.DstPort,
			"scan_type": "syn",
		}

	case 1001, 4001:
		event.EventType = "connection"
		event.Severity = "info"
		event.Data = map[string]any{
			"protocol": protocol,
			"dst_host": oc.DstHost,
			"dst_port": oc.DstPort,
		}

	case 9001, 11001, 12001, 13001:
		event.EventType = "connection"
		event.Severity = "info"
		data := map[string]any{
			"protocol": protocol,
			"dst_host": oc.DstHost,
			"dst_port": oc.DstPort,
		}
		if community, ok := oc.LogData["COMMUNITY_STRING"].(string); ok {
			data["community_string"] = community
		}
		event.Data = data

	default:
		return nil, nil
	}

	return &event, nil
}

func hashPassword(pw string) string {
	if pw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(pw))
	return hex.EncodeToString(sum[:])
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
