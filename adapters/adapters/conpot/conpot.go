// Package conpot implements the CI/CDecoy adapter for the Conpot ICS/SCADA honeypot.
//
// Conpot emulates industrial control system protocols: S7comm (Siemens PLCs),
// Modbus, BACnet, IPMI, EtherNet/IP, HTTP, FTP, TFTP, and SNMP.  It writes
// plain-text log lines (not JSON) to a log file.
//
// This adapter tails the text log and translates each line into the CI/CDecoy
// common event schema for publishing to NATS.
//
// Conpot log line patterns we handle:
//
//	"New {proto} session from {ip}"      -> connection  (new session)
//	"New {Proto} connection from {ip}:{port}" -> connection  (new TCP/UDP connection)
//	"{Proto} traffic to"                 -> command.exec (protocol-specific traffic)
//	"Received {data}"                    -> command.exec (protocol-specific request)
//
// Lines containing "Exception", "Error", or "Traceback" are internal errors
// and are silently skipped.
//
// Severity classification follows the inherent risk of the protocol:
//
//	high:   s7comm, modbus (direct PLC/controller access)
//	medium: bacnet, ipmi, enip, snmp (device management protocols)
//	info:   ftp, tftp, http (generic services)
//
// Conpot docs: https://conpot.readthedocs.io/
package conpot

import (
	"bufio"
	"context"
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

// ConpotAdapter reads Conpot's plain-text log and emits CI/CDecoy events.
type ConpotAdapter struct {
	cfg    Config
	common adapter.Config
	logger *slog.Logger

	// Metrics
	eventsEmitted int64
	eventsSkipped int64
	errors        int64
	lastEventTime atomic.Value // stores time.Time
}

// Config holds Conpot-specific adapter configuration.
type Config struct {
	// Path to Conpot's text log file.
	// Default: /var/log/conpot/conpot.log
	LogPath string `yaml:"log_path" env:"CONPOT_LOG_PATH"`

	// CheckpointPath is the file where the byte offset is persisted.
	// If empty, checkpointing is disabled and the adapter seeks to end.
	CheckpointPath string `yaml:"checkpoint_path" env:"CONPOT_CHECKPOINT_PATH"`

	// Backfill, when true, starts reading from the beginning of the log
	// instead of the end. Useful for initial deployment to process
	// historical data.
	Backfill bool `yaml:"backfill" env:"CONPOT_BACKFILL"`
}

// DefaultConfig returns sensible defaults.
func DefaultConfig() Config {
	return Config{
		LogPath: "/var/log/conpot/conpot.log",
	}
}

// New creates a ConpotAdapter with the given configuration.
func New(cfg Config, common adapter.Config, logger *slog.Logger) *ConpotAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "conpot"
	}
	return &ConpotAdapter{
		cfg:    cfg,
		common: common,
		logger: logger,
	}
}

func (a *ConpotAdapter) Name() string { return "conpot" }

func (a *ConpotAdapter) HealthCheck(ctx context.Context) error {
	_, err := os.Stat(a.cfg.LogPath)
	return err
}

// Metrics returns a snapshot of the adapter's internal counters.
func (a *ConpotAdapter) Metrics() (emitted, skipped, errors int64, lastEvent time.Time) {
	emitted = atomic.LoadInt64(&a.eventsEmitted)
	skipped = atomic.LoadInt64(&a.eventsSkipped)
	errors = atomic.LoadInt64(&a.errors)
	if v := a.lastEventTime.Load(); v != nil {
		lastEvent = v.(time.Time)
	}
	return
}

// Start tails the Conpot log and emits normalized events.
func (a *ConpotAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("conpot adapter starting",
		"log_path", a.cfg.LogPath,
		"decoy_name", a.common.DecoyName,
		"checkpoint_path", a.cfg.CheckpointPath,
		"backfill", a.cfg.Backfill,
	)

	f, err := os.Open(a.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("open conpot log: %w", err)
	}
	defer f.Close()

	// Determine the initial seek position.
	if err := a.seekToStart(f); err != nil {
		return err
	}

	// 1 MB buffer for long log lines.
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
					a.logger.Warn("failed to translate conpot event",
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
func (a *ConpotAdapter) seekToStart(f *os.File) error {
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
				return fmt.Errorf("stat conpot log: %w", statErr)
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
func (a *ConpotAdapter) checkRotation(current *os.File) (rotated bool, newFile *os.File, err error) {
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
	// or the file on disk is a different file (inode changed).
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

func (a *ConpotAdapter) logMetrics() {
	emitted := atomic.LoadInt64(&a.eventsEmitted)
	skipped := atomic.LoadInt64(&a.eventsSkipped)
	errs := atomic.LoadInt64(&a.errors)
	var lastStr string
	if v := a.lastEventTime.Load(); v != nil {
		lastStr = v.(time.Time).Format(time.RFC3339)
	}
	a.logger.Info("conpot adapter metrics",
		"events_emitted", emitted,
		"events_skipped", skipped,
		"errors", errs,
		"last_event_time", lastStr,
	)
}

// -- Regex patterns for Conpot log lines --

var (
	// Timestamp at the start of every Conpot log line: 2026-12-24 05:25:12,134
	tsLayout = "2006-01-02 15:04:05,000"

	// Session UUID in parentheses at end of line: (248f28f9-0c0d-42a4-ab8f-f58e66e84244)
	sessionRe = regexp.MustCompile(`\(([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\)\s*$`)

	// "New {protocol} session from {ip}"
	sessionLineRe = regexp.MustCompile(`(?i)New\s+(\S+)\s+session\s+from\s+(\S+)`)

	// "New {Protocol} connection from {ip}:{port}."
	connectionLineRe = regexp.MustCompile(`(?i)New\s+(\S+)\s+connection\s+from\s+([^:]+):(\d+)`)

	// "{Protocol} traffic to"
	trafficLineRe = regexp.MustCompile(`(?i)(\S+)\s+traffic\s+to\s+(.+)`)

	// "Received {data}"
	receivedLineRe = regexp.MustCompile(`(?i)Received\s+(.+)`)

	// Internal error lines to skip.
	skipPatterns = []string{"Exception", "Error", "Traceback"}
)

// protocolMap normalizes Conpot protocol names to CI/CDecoy-friendly names.
var protocolMap = map[string]string{
	"s7comm":  "s7comm",
	"s7":      "s7comm",
	"modbus":  "modbus",
	"bacnet":  "bacnet",
	"ipmi":    "ipmi",
	"enip":    "enip",
	"http":    "http",
	"ftp":     "ftp",
	"tftp":    "tftp",
	"snmp":    "snmp",
	"cotp":    "s7comm", // COTP is the transport layer for S7comm
}

// protocolSeverity maps normalized protocol names to baseline severity.
var protocolSeverity = map[string]string{
	"s7comm": "high",   // direct PLC access
	"modbus": "high",   // direct controller access
	"bacnet": "medium", // building automation / device management
	"ipmi":   "medium", // server management
	"enip":   "medium", // industrial ethernet
	"snmp":   "medium", // network management
	"ftp":    "info",   // generic service
	"tftp":   "info",   // generic service
	"http":   "info",   // generic service
}

// normalizeProtocol maps a raw protocol string from the log to a canonical name.
func normalizeProtocol(raw string) string {
	lower := strings.ToLower(raw)
	if mapped, ok := protocolMap[lower]; ok {
		return mapped
	}
	return lower
}

// severityForProtocol returns the baseline severity for a given normalized protocol.
func severityForProtocol(proto string) string {
	if sev, ok := protocolSeverity[proto]; ok {
		return sev
	}
	return "medium" // ICS probing is inherently interesting
}

// translate converts a raw Conpot text log line into a CI/CDecoy event.
// Returns nil for lines we skip (errors, tracebacks, unrecognized lines).
func (a *ConpotAdapter) translate(line string) (*schema.Event, error) {
	// Skip internal error lines.
	for _, pattern := range skipPatterns {
		if strings.Contains(line, pattern) {
			return nil, nil
		}
	}

	// Extract timestamp (first 23 characters: "2026-12-24 05:25:12,134").
	if len(line) < 24 {
		return nil, nil // too short to be a valid log line
	}
	tsStr := line[:23]
	ts, tsErr := time.Parse(tsLayout, tsStr)

	// Extract the message portion (after timestamp + space).
	msg := strings.TrimSpace(line[23:])
	if msg == "" {
		return nil, nil
	}

	// Extract session UUID from end of line.
	sessionID := ""
	if m := sessionRe.FindStringSubmatch(line); len(m) == 2 {
		sessionID = m[1]
	}

	// Build the base event.
	event := schema.NewEvent("conpot", a.common.DecoyName, a.common.DecoyTier)

	if tsErr == nil {
		event.Timestamp = ts
	}

	if sessionID != "" {
		event.SessionID = a.common.SessionPrefix + "-" + sessionID
	}

	// Try each line pattern in order.

	// 1. "New {protocol} session from {ip}"
	if m := sessionLineRe.FindStringSubmatch(msg); len(m) == 3 {
		proto := normalizeProtocol(m[1])
		ip := m[2]

		event.EventType = "connection"
		event.Severity = severityForProtocol(proto)
		event.SourceIP = ip
		event.Adapter.OriginalEventID = "conpot.session.new"
		event.Data = map[string]any{
			"protocol": proto,
			"action":   "session_start",
		}
		return &event, nil
	}

	// 2. "New {Protocol} connection from {ip}:{port}."
	if m := connectionLineRe.FindStringSubmatch(msg); len(m) == 4 {
		proto := normalizeProtocol(m[1])
		ip := m[2]
		port, _ := strconv.Atoi(m[3])

		event.EventType = "connection"
		event.Severity = severityForProtocol(proto)
		event.SourceIP = ip
		event.SourcePort = port
		event.Adapter.OriginalEventID = "conpot.connection.new"
		event.Data = map[string]any{
			"protocol": proto,
			"action":   "connection_start",
		}
		return &event, nil
	}

	// 3. "{Protocol} traffic to"
	if m := trafficLineRe.FindStringSubmatch(msg); len(m) == 3 {
		proto := normalizeProtocol(m[1])
		detail := strings.TrimSpace(m[2])
		// Remove trailing session UUID for cleaner detail.
		if idx := strings.LastIndex(detail, "("); idx > 0 {
			detail = strings.TrimSpace(detail[:idx])
		}

		event.EventType = "command.exec"
		event.Severity = severityForProtocol(proto)
		event.Adapter.OriginalEventID = "conpot.traffic"
		event.Data = map[string]any{
			"protocol": proto,
			"action":   "traffic",
			"detail":   detail,
		}
		return &event, nil
	}

	// 4. "Received {data}"
	if m := receivedLineRe.FindStringSubmatch(msg); len(m) == 2 {
		detail := strings.TrimSpace(m[1])
		// Remove trailing session UUID.
		if idx := strings.LastIndex(detail, "("); idx > 0 {
			detail = strings.TrimSpace(detail[:idx])
		}

		// Try to infer protocol from detail content.
		proto := inferProtocol(detail)

		event.EventType = "command.exec"
		event.Severity = severityForProtocol(proto)
		event.Adapter.OriginalEventID = "conpot.received"
		event.Data = map[string]any{
			"protocol": proto,
			"action":   "received",
			"detail":   detail,
		}
		return &event, nil
	}

	// Unrecognized line format -- skip.
	return nil, nil
}

// inferProtocol attempts to determine the protocol from a "Received" line's content.
func inferProtocol(detail string) string {
	lower := strings.ToLower(detail)
	keywords := []struct {
		keyword  string
		protocol string
	}{
		{"cotp", "s7comm"},
		{"s7", "s7comm"},
		{"modbus", "modbus"},
		{"bacnet", "bacnet"},
		{"ipmi", "ipmi"},
		{"enip", "enip"},
		{"snmp", "snmp"},
		{"ftp", "ftp"},
		{"tftp", "tftp"},
		{"http", "http"},
	}
	for _, kw := range keywords {
		if strings.Contains(lower, kw.keyword) {
			return kw.protocol
		}
	}
	return "unknown"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
