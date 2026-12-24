// Package cowrie implements the CI/CDecoy adapter for Cowrie SSH/Telnet honeypot.
//
// Cowrie outputs structured JSON events to a log file or various backends.
// This adapter tails the JSON log and translates each event into the
// CI/CDecoy common schema for publishing to NATS.
//
// Cowrie event types we handle:
//   cowrie.session.connect          -> connection
//   cowrie.login.success            -> auth.attempt (accepted: true)
//   cowrie.login.failed             -> auth.attempt (accepted: false)
//   cowrie.command.input            -> command.exec
//   cowrie.command.failed           -> command.exec (with failed flag)
//   cowrie.session.file_download    -> file.access
//   cowrie.session.file_upload      -> file.access
//   cowrie.session.closed           -> session.closed
//   cowrie.client.version           -> connection (SSH client info)
//   cowrie.client.kex               -> connection (key exchange details)
//   cowrie.direct-tcpip.request     -> connection (port forwarding)
//
// Cowrie docs: https://docs.cowrie.org/en/latest/
package cowrie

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
	"strings"
	"sync/atomic"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/checkpoint"
	"github.com/cicdecoy/adapters/pkg/schema"
)

// CowrieAdapter reads Cowrie's JSON log and emits CI/CDecoy events.
type CowrieAdapter struct {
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
	// Path to Cowrie's JSON log file.
	// Default: /var/log/cowrie/cowrie.json (standard Cowrie location)
	LogPath string `yaml:"log_path" env:"COWRIE_LOG_PATH"`

	// CheckpointPath is the file where the byte offset is persisted.
	// If empty, checkpointing is disabled and the adapter seeks to end.
	CheckpointPath string `yaml:"checkpoint_path" env:"COWRIE_CHECKPOINT_PATH"`

	// Backfill, when true, starts reading from the beginning of the log
	// instead of the end. Useful for initial deployment to process
	// historical data.
	Backfill bool `yaml:"backfill" env:"COWRIE_BACKFILL"`
}

func DefaultConfig() Config {
	return Config{
		LogPath: "/var/log/cowrie/cowrie.json",
	}
}

func New(cfg Config, common adapter.Config, logger *slog.Logger) *CowrieAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "cowrie"
	}
	return &CowrieAdapter{
		cfg:    cfg,
		common: common,
		logger: logger,
	}
}

func (a *CowrieAdapter) Name() string { return "cowrie" }

func (a *CowrieAdapter) HealthCheck(ctx context.Context) error {
	_, err := os.Stat(a.cfg.LogPath)
	return err
}

// Metrics returns a snapshot of the adapter's internal counters.
func (a *CowrieAdapter) Metrics() (emitted, skipped, errors int64, lastEvent time.Time) {
	emitted = atomic.LoadInt64(&a.eventsEmitted)
	skipped = atomic.LoadInt64(&a.eventsSkipped)
	errors = atomic.LoadInt64(&a.errors)
	if v := a.lastEventTime.Load(); v != nil {
		lastEvent = v.(time.Time)
	}
	return
}

// Start tails the Cowrie JSON log and emits normalized events.
func (a *CowrieAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("cowrie adapter starting",
		"log_path", a.cfg.LogPath,
		"decoy_name", a.common.DecoyName,
		"checkpoint_path", a.cfg.CheckpointPath,
		"backfill", a.cfg.Backfill,
	)

	f, err := os.Open(a.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("open cowrie log: %w", err)
	}
	defer f.Close()

	// Determine the initial seek position.
	if err := a.seekToStart(f); err != nil {
		return err
	}

	// 1 MB buffer for large JSON lines (long command outputs, etc.)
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
					a.logger.Warn("failed to translate cowrie event",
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

				// No new lines -- back off briefly then retry.
				time.Sleep(100 * time.Millisecond)
			}
		}
	}
}

// seekToStart positions the file cursor based on configuration and
// checkpoint state.
func (a *CowrieAdapter) seekToStart(f *os.File) error {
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
			// Validate the offset against the current file size.
			info, statErr := f.Stat()
			if statErr != nil {
				return fmt.Errorf("stat cowrie log: %w", statErr)
			}
			if offset > info.Size() {
				// File was truncated/rotated since last run.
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
		// Checkpoint file missing or corrupt -- fall through to seek-to-end.
		a.logger.Info("no valid checkpoint found, seeking to end of file")
	}

	// Default: seek to end (only process new events).
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("seek to end: %w", err)
	}
	return nil
}

// checkRotation detects whether the log file has been rotated (size shrank
// or inode changed). If rotation is detected, it opens the new file and
// returns it. The caller is responsible for closing the old file.
func (a *CowrieAdapter) checkRotation(current *os.File) (rotated bool, newFile *os.File, err error) {
	currentInfo, err := current.Stat()
	if err != nil {
		return false, nil, fmt.Errorf("stat current file: %w", err)
	}

	diskInfo, err := os.Stat(a.cfg.LogPath)
	if err != nil {
		if os.IsNotExist(err) {
			// File gone -- rotation in progress, wait.
			return false, nil, nil
		}
		return false, nil, fmt.Errorf("stat log path: %w", err)
	}

	curPos, _ := current.Seek(0, io.SeekCurrent)

	// Rotation indicators: file on disk is smaller than our position,
	// or the file on disk is a different file (inode changed, detected
	// by size being smaller since Go's os.SameFile handles the rest).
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

		// Reset checkpoint to beginning of new file.
		if a.cfg.CheckpointPath != "" {
			if cpErr := checkpoint.Write(a.cfg.CheckpointPath, 0); cpErr != nil {
				a.logger.Warn("failed to reset checkpoint after rotation", "error", cpErr)
			}
		}

		return true, newF, nil
	}

	return false, nil, nil
}

func (a *CowrieAdapter) logMetrics() {
	emitted := atomic.LoadInt64(&a.eventsEmitted)
	skipped := atomic.LoadInt64(&a.eventsSkipped)
	errs := atomic.LoadInt64(&a.errors)
	var lastStr string
	if v := a.lastEventTime.Load(); v != nil {
		lastStr = v.(time.Time).Format(time.RFC3339)
	}
	a.logger.Info("cowrie adapter metrics",
		"events_emitted", emitted,
		"events_skipped", skipped,
		"errors", errs,
		"last_event_time", lastStr,
	)
}

// ── Cowrie JSON structures ────────────────────────────────

// cowrieEvent is the raw JSON structure Cowrie writes.
type cowrieEvent struct {
	EventID   string `json:"eventid"`   // e.g. "cowrie.login.success"
	Timestamp string `json:"timestamp"` // "2024-01-18T14:03:22.847123Z"
	Session   string `json:"session"`   // Cowrie's session hex ID
	Src_IP    string `json:"src_ip"`
	Src_Port  int    `json:"src_port"`
	Dst_IP    string `json:"dst_ip"`
	Dst_Port  int    `json:"dst_port"`
	Sensor    string `json:"sensor"`
	Message   string `json:"message"`

	// Auth fields
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`

	// Command fields
	Input   string `json:"input,omitempty"`
	Success bool   `json:"success,omitempty"`

	// File transfer fields
	URL      string `json:"url,omitempty"`
	DestFile string `json:"destfile,omitempty"`
	Shasum   string `json:"shasum,omitempty"`
	Outfile  string `json:"outfile,omitempty"`

	// Client info
	Version  string `json:"version,omitempty"`  // SSH client version string
	HasshHex string `json:"hassh,omitempty"`    // HASSH fingerprint
	KexAlgs  string `json:"kexAlgs,omitempty"`  // Key exchange algorithms
	EncCS    string `json:"encCS,omitempty"`     // Encryption client->server
	MacCS    string `json:"macCS,omitempty"`     // MAC client->server
	CompCS   string `json:"compCS,omitempty"`    // Compression client->server

	// Port forwarding (direct-tcpip)
	DestHost string `json:"destHost,omitempty"`
	DestPort int    `json:"destPort,omitempty"`
}

// ── Translation logic ─────────────────────────────────────

// translate converts a raw Cowrie JSON line into a CI/CDecoy event.
// Returns nil for event types we don't care about (e.g. internal cowrie logs).
func (a *CowrieAdapter) translate(raw []byte) (*schema.Event, error) {
	var ce cowrieEvent
	if err := json.Unmarshal(raw, &ce); err != nil {
		return nil, fmt.Errorf("unmarshal cowrie event: %w", err)
	}

	// Build the base event from our common schema
	event := schema.NewEvent("cowrie", a.common.DecoyName, a.common.DecoyTier)

	// Use Cowrie's timestamp if available
	if ts, err := time.Parse("2006-01-02T15:04:05.999999Z", ce.Timestamp); err == nil {
		event.Timestamp = ts
	}

	// Map Cowrie session ID -> CI/CDecoy session ID with prefix
	event.SessionID = a.common.SessionPrefix + "-" + ce.Session

	// Network context
	event.SourceIP = ce.Src_IP
	event.SourcePort = ce.Src_Port

	// Preserve Cowrie's original event ID for debugging
	event.Adapter.OriginalEventID = ce.EventID

	// ── Map Cowrie event types to CI/CDecoy event types ──
	switch ce.EventID {

	case "cowrie.session.connect":
		event.EventType = "connection"
		event.Severity = "info"
		event.Data = map[string]any{
			"dst_ip":   ce.Dst_IP,
			"dst_port": ce.Dst_Port,
			"protocol": "ssh",
			"sensor":   ce.Sensor,
		}

	case "cowrie.client.version":
		event.EventType = "connection"
		event.Severity = "info"
		event.Data = map[string]any{
			"ssh_client_version": ce.Version,
			"hassh":              ce.HasshHex,
		}

	case "cowrie.client.kex":
		event.EventType = "connection"
		event.Severity = "info"
		event.Data = map[string]any{
			"kex_algorithms":    ce.KexAlgs,
			"encryption_cs":     ce.EncCS,
			"mac_cs":            ce.MacCS,
			"compression_cs":    ce.CompCS,
			"hassh":             ce.HasshHex,
			"crypto_negotiation": true,
		}

	case "cowrie.direct-tcpip.request":
		event.EventType = "connection"
		event.Severity = "high"
		event.Data = map[string]any{
			"tunnel_type": "direct-tcpip",
			"dst_host":    ce.DestHost,
			"dst_port":    ce.DestPort,
			"src_ip":      ce.Src_IP,
			"protocol":    "ssh",
		}

	case "cowrie.login.success":
		event.EventType = "auth.attempt"
		event.Severity = "medium"
		event.Data = map[string]any{
			"client_ip":     ce.Src_IP,
			"client_port":   ce.Src_Port,
			"username":      ce.Username,
			"password":      ce.Password,
			"password_hash": hashPassword(ce.Password),
			"method":        "password",
			"accepted":      true,
			"reason":        "honeypot_accept",
		}

	case "cowrie.login.failed":
		event.EventType = "auth.attempt"
		event.Severity = "info"
		event.Data = map[string]any{
			"client_ip":     ce.Src_IP,
			"client_port":   ce.Src_Port,
			"username":      ce.Username,
			"password":      ce.Password,
			"password_hash": hashPassword(ce.Password),
			"method":        "password",
			"accepted":      false,
		}

	case "cowrie.command.input":
		event.EventType = "command.exec"
		event.Severity = classifyCommandSeverity(ce.Input)
		event.Data = map[string]any{
			"command":  ce.Input,
			"username": ce.Username,
		}

	case "cowrie.command.failed":
		event.EventType = "command.exec"
		event.Severity = "info"
		event.Data = map[string]any{
			"command":  ce.Input,
			"username": ce.Username,
			"failed":   true,
		}

	case "cowrie.session.file_download":
		event.EventType = "file.access"
		event.Severity = "high"
		event.Data = map[string]any{
			"access_type": "download",
			"url":         ce.URL,
			"dest_file":   ce.DestFile,
			"sha256":      ce.Shasum,
		}

	case "cowrie.session.file_upload":
		event.EventType = "file.access"
		event.Severity = "high"
		event.Data = map[string]any{
			"access_type": "upload",
			"outfile":     ce.Outfile,
			"sha256":      ce.Shasum,
		}

	case "cowrie.session.closed":
		event.EventType = "session.closed"
		event.Severity = "info"
		event.Data = map[string]any{
			"message": ce.Message,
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

// classifyCommandSeverity does a rough baseline severity classification
// based on the command content. This is NOT the ATT&CK mapping -- that
// happens in the enrichment service downstream. This is just so the
// event arrives with a reasonable severity before enrichment runs.
func classifyCommandSeverity(cmd string) string {
	lower := strings.ToLower(cmd)

	// Critical: strong indicators of active exploitation or data exfil
	criticalIndicators := []string{
		"mkfifo", "/dev/shm/", "busybox", "tftp ",
		"dd if=/dev/", "openssl enc", "cryptsetup",
	}
	for _, indicator := range criticalIndicators {
		if strings.Contains(lower, indicator) {
			return "critical"
		}
	}

	// High: clear signs of post-exploitation
	highIndicators := []string{
		"/etc/shadow", "/etc/passwd", ".ssh/", "authorized_keys",
		"wget ", "curl ", "chmod +x", "nc -", "ncat ",
		"/dev/tcp/", "base64", "python -c", "perl -e",
		"iptables", "history -c", "rm -rf",
		"nmap ", "masscan ", "zmap ",
		"crontab ", "/etc/cron", "systemctl ",
		"useradd ", "usermod ", "passwd ",
		"ld_preload", "ptrace", "/proc/self/",
		"socat ", "mknod ",
	}
	for _, indicator := range highIndicators {
		if strings.Contains(lower, indicator) {
			return "high"
		}
	}

	// Medium: reconnaissance
	mediumIndicators := []string{
		"whoami", "id", "uname", "ifconfig", "ip addr",
		"cat /proc", "ps aux", "netstat", "ss -", "ls -la",
		"find /", "env", "printenv",
		"hostname", "df -", "mount", "lsblk",
		"last ", "w ", "who ", "lsof",
		"dpkg ", "rpm -", "apt ", "yum ",
		"service ", "chkconfig",
	}
	for _, indicator := range mediumIndicators {
		if strings.Contains(lower, indicator) {
			return "medium"
		}
	}

	return "info"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
