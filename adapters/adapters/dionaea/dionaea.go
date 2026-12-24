// Package dionaea implements the CI/CDecoy adapter for the Dionaea honeypot.
//
// Dionaea captures malware by emulating vulnerable services (SMB, HTTP,
// FTP, MSSQL, MySQL, SIP, etc.). Its primary value is malware collection,
// but the connection and credential data is useful CTI too.
//
// Dionaea can log to JSON via its log_json module or to SQLite.
// This adapter reads from the JSON log (simpler, streamable).
//
// Dionaea JSON event types we handle:
//   connection        -> connection
//   download          -> file.access
//   download_complete -> file.access (malware captured)
//   login             -> auth.attempt
//   sip_command       -> command.exec (SIP/VoIP attacks)
//
// Dionaea docs: https://dionaea.readthedocs.io/
package dionaea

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

type DionaeaAdapter struct {
	cfg    Config
	common adapter.Config
	logger *slog.Logger

	// Metrics
	eventsEmitted int64
	eventsSkipped int64
	errors        int64
	lastEventTime atomic.Value // stores time.Time
}

type Config struct {
	LogPath string `yaml:"log_path" env:"DIONAEA_LOG_PATH"`

	// CheckpointPath is the file where the byte offset is persisted.
	// If empty, checkpointing is disabled and the adapter seeks to end.
	CheckpointPath string `yaml:"checkpoint_path" env:"DIONAEA_CHECKPOINT_PATH"`

	// Backfill, when true, starts reading from the beginning of the log
	// instead of the end. Useful for initial deployment to process
	// historical data.
	Backfill bool `yaml:"backfill" env:"DIONAEA_BACKFILL"`
}

func DefaultConfig() Config {
	return Config{
		LogPath: "/var/lib/dionaea/dionaea.json",
	}
}

func New(cfg Config, common adapter.Config, logger *slog.Logger) *DionaeaAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "dionaea"
	}
	return &DionaeaAdapter{
		cfg:    cfg,
		common: common,
		logger: logger,
	}
}

func (a *DionaeaAdapter) Name() string { return "dionaea" }

func (a *DionaeaAdapter) HealthCheck(ctx context.Context) error {
	_, err := os.Stat(a.cfg.LogPath)
	return err
}

// Metrics returns a snapshot of the adapter's internal counters.
func (a *DionaeaAdapter) Metrics() (emitted, skipped, errors int64, lastEvent time.Time) {
	emitted = atomic.LoadInt64(&a.eventsEmitted)
	skipped = atomic.LoadInt64(&a.eventsSkipped)
	errors = atomic.LoadInt64(&a.errors)
	if v := a.lastEventTime.Load(); v != nil {
		lastEvent = v.(time.Time)
	}
	return
}

func (a *DionaeaAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("dionaea adapter starting",
		"log_path", a.cfg.LogPath,
		"decoy_name", a.common.DecoyName,
		"checkpoint_path", a.cfg.CheckpointPath,
		"backfill", a.cfg.Backfill,
	)

	f, err := os.Open(a.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("open dionaea log: %w", err)
	}
	defer f.Close()

	// Determine the initial seek position.
	if err := a.seekToStart(f); err != nil {
		return err
	}

	// 1 MB buffer for large JSON lines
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
					a.logger.Warn("failed to translate dionaea event",
						"error", err,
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

				// Persist checkpoint after every emitted event.
				if a.cfg.CheckpointPath != "" {
					offset, _ := f.Seek(0, io.SeekCurrent)
					if cpErr := checkpoint.Write(a.cfg.CheckpointPath, offset); cpErr != nil {
						a.logger.Warn("failed to write checkpoint",
							"error", cpErr,
						)
					}
				}

				if count%1000 == 0 {
					a.logMetrics()
				}
			} else {
				// Check for log rotation before sleeping.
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

// seekToStart positions the file cursor based on configuration and
// checkpoint state.
func (a *DionaeaAdapter) seekToStart(f *os.File) error {
	if a.cfg.Backfill {
		a.logger.Info("backfill mode: reading from beginning of file")
		return nil // already at offset 0
	}

	// Try to restore from checkpoint.
	if a.cfg.CheckpointPath != "" {
		offset, ok, err := checkpoint.Read(a.cfg.CheckpointPath)
		if err != nil {
			return fmt.Errorf("read checkpoint: %w", err)
		}
		if ok {
			info, statErr := f.Stat()
			if statErr != nil {
				return fmt.Errorf("stat dionaea log: %w", statErr)
			}
			if offset > info.Size() {
				a.logger.Warn("checkpoint offset exceeds file size, starting from beginning",
					"checkpoint_offset", offset,
					"file_size", info.Size(),
				)
				return nil
			}

			a.logger.Info("resuming from checkpoint",
				"offset", offset,
			)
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

// checkRotation detects whether the log file has been rotated (size shrank
// or inode changed). If rotation is detected, it opens the new file and
// returns it. The caller is responsible for closing the old file.
func (a *DionaeaAdapter) checkRotation(current *os.File) (rotated bool, newFile *os.File, err error) {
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

func (a *DionaeaAdapter) logMetrics() {
	emitted := atomic.LoadInt64(&a.eventsEmitted)
	skipped := atomic.LoadInt64(&a.eventsSkipped)
	errs := atomic.LoadInt64(&a.errors)
	var lastStr string
	if v := a.lastEventTime.Load(); v != nil {
		lastStr = v.(time.Time).Format(time.RFC3339)
	}
	a.logger.Info("dionaea adapter metrics",
		"events_emitted", emitted,
		"events_skipped", skipped,
		"errors", errs,
		"last_event_time", lastStr,
	)
}

// ── Dionaea JSON structures ───────────────────────────────

type dionaeaEvent struct {
	Type      string `json:"type"`      // "connection", "download", etc.
	Timestamp string `json:"timestamp"`
	ConnID    int64  `json:"connection"` // Dionaea uses numeric connection IDs

	// Connection fields
	LocalIP    string `json:"local_host"`
	LocalPort  int    `json:"local_port"`
	RemoteIP   string `json:"remote_host"`
	RemotePort int    `json:"remote_port"`
	Protocol   string `json:"protocol"`  // "smbd", "httpd", "ftpd", etc.
	Transport  string `json:"transport"` // "tcp", "udp"

	// Download fields
	URL     string `json:"url,omitempty"`
	MD5     string `json:"md5hash,omitempty"`
	SHA512  string `json:"sha512hash,omitempty"`

	// Download complete fields
	FileSize int64  `json:"file_size,omitempty"`
	FileName string `json:"file_name,omitempty"`

	// Auth fields
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Action   string `json:"action,omitempty"` // "login", "reject", "accept", etc.

	// SIP fields
	SIPMethod  string `json:"sip_method,omitempty"`  // REGISTER, INVITE, etc.
	SIPCallID  string `json:"sip_call_id,omitempty"`
	SIPUserAgent string `json:"sip_user_agent,omitempty"`
}

func (a *DionaeaAdapter) translate(raw []byte) (*schema.Event, error) {
	var de dionaeaEvent
	if err := json.Unmarshal(raw, &de); err != nil {
		return nil, fmt.Errorf("unmarshal dionaea event: %w", err)
	}

	event := schema.NewEvent("dionaea", a.common.DecoyName, a.common.DecoyTier)

	if ts, err := time.Parse("2006-01-02 15:04:05", de.Timestamp); err == nil {
		event.Timestamp = ts
	}

	// Dionaea uses numeric connection IDs -- prefix to avoid collisions
	event.SessionID = fmt.Sprintf("%s-%d", a.common.SessionPrefix, de.ConnID)
	event.SourceIP = de.RemoteIP
	event.SourcePort = de.RemotePort
	event.Adapter.OriginalEventID = fmt.Sprintf("dionaea-conn-%d", de.ConnID)

	// Map Dionaea's protocol identifiers to readable names
	protocol := mapDionaeaProtocol(de.Protocol)

	switch de.Type {

	case "connection":
		event.EventType = "connection"
		event.Severity = "info"
		event.Data = map[string]any{
			"dst_ip":    de.LocalIP,
			"dst_port":  de.LocalPort,
			"protocol":  protocol,
			"transport": de.Transport,
		}

	case "download":
		event.EventType = "file.access"
		event.Severity = "high"
		event.Data = map[string]any{
			"access_type": "download",
			"url":         de.URL,
			"md5":         de.MD5,
			"sha512":      de.SHA512,
			"protocol":    protocol,
		}

	case "download_complete":
		event.EventType = "file.access"
		event.Severity = "critical"
		event.Data = map[string]any{
			"access_type": "download_complete",
			"url":         de.URL,
			"md5":         de.MD5,
			"sha512":      de.SHA512,
			"file_size":   de.FileSize,
			"file_name":   de.FileName,
			"protocol":    protocol,
		}

	case "login":
		event.EventType = "auth.attempt"
		event.Severity = "medium"
		event.Data = map[string]any{
			"client_ip":     de.RemoteIP,
			"client_port":   de.RemotePort,
			"username":      de.Username,
			"password":      de.Password,
			"password_hash": hashPassword(de.Password),
			"method":        "password",
			"protocol":      protocol,
			"accepted":      de.Action == "accept" || de.Action == "login",
		}

	case "sip_command":
		event.EventType = "command.exec"
		event.Severity = classifySIPSeverity(de.SIPMethod)
		event.Data = map[string]any{
			"command":        de.SIPMethod,
			"protocol":       "sip",
			"sip_call_id":    de.SIPCallID,
			"sip_user_agent": de.SIPUserAgent,
		}

	default:
		return nil, nil
	}

	return &event, nil
}

// hashPassword returns a SHA-256 hex digest of the password for correlation
// purposes. This avoids storing the plaintext while still allowing analysts
// to correlate identical passwords across sessions.
func hashPassword(pw string) string {
	if pw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(pw))
	return hex.EncodeToString(sum[:])
}

// classifySIPSeverity assigns severity based on the SIP method.
// INVITE and REGISTER are commonly used in VoIP fraud/scanning.
func classifySIPSeverity(method string) string {
	switch method {
	case "INVITE":
		return "high"
	case "REGISTER":
		return "medium"
	case "OPTIONS":
		return "info"
	default:
		return "medium"
	}
}

// mapDionaeaProtocol translates Dionaea's internal protocol names
// to human-readable protocol names.
func mapDionaeaProtocol(p string) string {
	switch p {
	case "smbd":
		return "smb"
	case "httpd":
		return "http"
	case "ftpd":
		return "ftp"
	case "mysqld":
		return "mysql"
	case "mssqld":
		return "mssql"
	case "SipSession":
		return "sip"
	case "pptp":
		return "pptp"
	case "upnp":
		return "upnp"
	case "epmapper":
		return "epmapper"
	case "memcache":
		return "memcached"
	case "mongod":
		return "mongodb"
	case "mqtt":
		return "mqtt"
	case "tftp":
		return "tftp"
	default:
		return p
	}
}
