// Package tpot implements the CI/CDecoy adapter for T-Pot.
//
// T-Pot aggregates multiple honeypots (Cowrie, Dionaea, Conpot,
// Honeytrap, Glutton, etc.) behind a management layer with ELK.
// Rather than writing individual adapters for each honeypot inside
// T-Pot, we read from T-Pot's Elasticsearch index where events are
// already aggregated.
//
// This means someone already running T-Pot can point CI/CDecoy
// at their Elasticsearch instance and immediately get ATT&CK-mapped
// CTI from data they're already collecting.
//
// T-Pot ES index patterns:
//
//	logstash-*         (legacy)
//	tpot-*             (newer versions)
//	Individual indices per honeypot: cowrie-*, dionaea-*, etc.
//
// T-Pot docs: https://github.com/telekom-security/tpotce
package tpot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/schema"
)

type TPotAdapter struct {
	cfg    Config
	common adapter.Config
	logger *slog.Logger
	client *http.Client

	// Track our read position per index
	lastTimestamp time.Time
}

type Config struct {
	// Elasticsearch URL for the T-Pot instance
	ElasticsearchURL string `yaml:"elasticsearch_url" env:"TPOT_ES_URL"`

	// Index pattern to query
	IndexPattern string `yaml:"index_pattern" env:"TPOT_INDEX_PATTERN"`

	// Poll interval for new events
	PollInterval time.Duration `yaml:"poll_interval" env:"TPOT_POLL_INTERVAL"`

	// Optional: filter to specific honeypot types
	HoneypotFilter []string `yaml:"honeypot_filter" env:"TPOT_HONEYPOT_FILTER"`

	// CheckpointPath is the file where the last processed timestamp is
	// persisted so the adapter can resume after restart.
	CheckpointPath string `yaml:"checkpoint_path" env:"TPOT_CHECKPOINT_PATH"`
}

func DefaultConfig() Config {
	return Config{
		ElasticsearchURL: "http://localhost:64298",
		IndexPattern:     "logstash-*",
		PollInterval:     5 * time.Second,
		HoneypotFilter:   nil, // all honeypots
	}
}

func New(cfg Config, common adapter.Config, logger *slog.Logger) *TPotAdapter {
	if common.SessionPrefix == "" {
		common.SessionPrefix = "tpot"
	}
	a := &TPotAdapter{
		cfg:          cfg,
		common:       common,
		logger:       logger,
		client:       &http.Client{Timeout: 30 * time.Second},
		lastTimestamp: time.Now().UTC(),
	}
	// Attempt to restore checkpoint from disk
	if cfg.CheckpointPath != "" {
		if ts, err := a.readCheckpoint(); err == nil {
			a.lastTimestamp = ts
			logger.Info("restored checkpoint", "timestamp", ts)
		}
	}
	return a
}

func (a *TPotAdapter) Name() string { return "tpot" }

func (a *TPotAdapter) HealthCheck(ctx context.Context) error {
	url := strings.TrimRight(a.cfg.ElasticsearchURL, "/") + "/_cluster/health"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("building health check request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("elasticsearch health check failed: %w", err)
	}
	defer resp.Body.Close()
	// Drain body so the connection can be reused
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("elasticsearch health check returned status %d", resp.StatusCode)
	}
	return nil
}

// Start polls Elasticsearch for new events and emits them.
func (a *TPotAdapter) Start(ctx context.Context, events chan<- schema.Event) error {
	a.logger.Info("tpot adapter starting",
		"elasticsearch", a.cfg.ElasticsearchURL,
		"index", a.cfg.IndexPattern,
		"decoy_name", a.common.DecoyName,
	)

	ticker := time.NewTicker(a.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			hits, err := a.queryNewEvents(ctx)
			if err != nil {
				a.logger.Error("elasticsearch query failed", "error", err)
				continue
			}
			for _, hit := range hits {
				event, err := a.translate(hit)
				if err != nil {
					a.logger.Warn("failed to translate tpot event", "error", err)
					continue
				}
				if event != nil {
					events <- *event
				}
			}
		}
	}
}

// -- Elasticsearch interaction ------------------------------------------------

// esHit represents a single document from T-Pot's ES index.
type esHit struct {
	Source map[string]any `json:"_source"`
	Index  string        `json:"_index"`
}

// esSearchResponse is the top-level Elasticsearch search response.
type esSearchResponse struct {
	Hits struct {
		Hits []esHit `json:"hits"`
	} `json:"hits"`
}

// buildQuery constructs the Elasticsearch query JSON for fetching events
// newer than the given timestamp. Exported for testing.
func (a *TPotAdapter) buildQuery() ([]byte, error) {
	must := []any{
		map[string]any{
			"range": map[string]any{
				"@timestamp": map[string]any{
					"gt": a.lastTimestamp.Format(time.RFC3339Nano),
				},
			},
		},
	}

	boolClause := map[string]any{
		"must": must,
	}

	if len(a.cfg.HoneypotFilter) > 0 {
		boolClause["filter"] = []any{
			map[string]any{
				"terms": map[string]any{
					"type": a.cfg.HoneypotFilter,
				},
			},
		}
	}

	query := map[string]any{
		"query": map[string]any{
			"bool": boolClause,
		},
		"sort": []any{
			map[string]any{"@timestamp": "asc"},
		},
		"size": 500,
	}

	return json.Marshal(query)
}

// queryNewEvents fetches events newer than our last checkpoint.
func (a *TPotAdapter) queryNewEvents(ctx context.Context) ([]esHit, error) {
	body, err := a.buildQuery()
	if err != nil {
		return nil, fmt.Errorf("building ES query: %w", err)
	}

	url := strings.TrimRight(a.cfg.ElasticsearchURL, "/") + "/" + a.cfg.IndexPattern + "/_search"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("building ES request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("elasticsearch request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading ES response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("elasticsearch returned status %d: %s", resp.StatusCode, string(respBody))
	}

	var esResp esSearchResponse
	if err := json.Unmarshal(respBody, &esResp); err != nil {
		return nil, fmt.Errorf("parsing ES response: %w", err)
	}

	hits := esResp.Hits.Hits

	// Update lastTimestamp from the last hit so we don't re-fetch
	if len(hits) > 0 {
		lastSrc := hits[len(hits)-1].Source
		if ts, ok := lastSrc["@timestamp"].(string); ok {
			if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
				a.lastTimestamp = t
			}
		}
		// Persist checkpoint
		if a.cfg.CheckpointPath != "" {
			if err := a.writeCheckpoint(); err != nil {
				a.logger.Warn("failed to write checkpoint", "error", err)
			}
		}
	}

	return hits, nil
}

// -- Checkpointing ------------------------------------------------------------

func (a *TPotAdapter) writeCheckpoint() error {
	data := []byte(a.lastTimestamp.Format(time.RFC3339Nano))
	if err := os.WriteFile(a.cfg.CheckpointPath, data, 0o600); err != nil {
		return fmt.Errorf("writing checkpoint: %w", err)
	}
	return nil
}

func (a *TPotAdapter) readCheckpoint() (time.Time, error) {
	data, err := os.ReadFile(a.cfg.CheckpointPath)
	if err != nil {
		return time.Time{}, fmt.Errorf("reading checkpoint: %w", err)
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
	if err != nil {
		return time.Time{}, fmt.Errorf("parsing checkpoint timestamp: %w", err)
	}
	return t, nil
}

// -- Translation logic --------------------------------------------------------

// translate converts a T-Pot ES document into a CI/CDecoy event.
// T-Pot normalizes some fields across honeypots, but the structure
// varies by which honeypot generated the event.
func (a *TPotAdapter) translate(hit esHit) (*schema.Event, error) {
	src := hit.Source

	event := schema.NewEvent("tpot", a.common.DecoyName, a.common.DecoyTier)
	event.Adapter.OriginalEventID = getString(src, "_id")

	// Parse timestamp
	if ts, ok := src["@timestamp"].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			event.Timestamp = t
		}
	}

	// Common T-Pot fields present across all honeypot types
	event.SourceIP = getString(src, "src_ip")
	event.SourcePort = getInt(src, "src_port")

	// Determine which honeypot generated this event
	honeypotType := getString(src, "type")

	// Build a session ID from honeypot type + source IP + time bucket
	// T-Pot doesn't always propagate the underlying honeypot's session ID,
	// so we synthesize one that enables reasonable correlation.
	event.SessionID = fmt.Sprintf("%s-%s-%s-%s",
		a.common.SessionPrefix,
		honeypotType,
		event.SourceIP,
		event.Timestamp.Format("20060102-150405"),
	)

	switch honeypotType {

	case "cowrie":
		return a.translateCowrie(event, src)

	case "dionaea":
		return a.translateDionaea(event, src)

	case "conpot":
		return a.translateConpot(event, src)

	case "heralding":
		return a.translateHeralding(event, src)

	case "mailoney":
		return a.translateMailoney(event, src)

	case "rdpy":
		return a.translateRdpy(event, src)

	case "tanner":
		return a.translateTanner(event, src)

	case "adbhoney":
		return a.translateAdbhoney(event, src)

	case "elasticpot":
		return a.translateElasticpot(event, src)

	case "ciscoasa":
		return a.translateCiscoasa(event, src)

	case "citrixhoneypot":
		return a.translateCitrixhoneypot(event, src)

	case "dicompot":
		return a.translateDicompot(event, src)

	case "medpot":
		return a.translateMedpot(event, src)

	case "honeytrap":
		return a.translateGeneric(event, src, "honeytrap")

	case "glutton":
		return a.translateGeneric(event, src, "glutton")

	default:
		// Unknown honeypot type -- still ingest as a generic connection
		return a.translateGeneric(event, src, honeypotType)
	}
}

// translateCowrie handles Cowrie events that came through T-Pot.
// T-Pot's Logstash pipeline partially normalizes Cowrie output.
func (a *TPotAdapter) translateCowrie(event schema.Event, src map[string]any) (*schema.Event, error) {
	eventID := getString(src, "eventid")

	switch eventID {
	case "cowrie.login.success", "cowrie.login.failed":
		event.EventType = "auth.attempt"
		event.Severity = "medium"
		accepted := eventID == "cowrie.login.success"
		event.Data = map[string]any{
			"client_ip": event.SourceIP,
			"username":  getString(src, "username"),
			"password":  getString(src, "password"),
			"method":    "password",
			"accepted":  accepted,
			"protocol":  "ssh",
		}

	case "cowrie.command.input":
		event.EventType = "command.exec"
		event.Severity = "medium"
		event.Data = map[string]any{
			"command":  getString(src, "input"),
			"username": getString(src, "username"),
			"protocol": "ssh",
		}

	case "cowrie.session.file_download":
		event.EventType = "file.access"
		event.Severity = "high"
		event.Data = map[string]any{
			"access_type": "download",
			"url":         getString(src, "url"),
			"sha256":      getString(src, "shasum"),
			"protocol":    "ssh",
		}

	default:
		event.EventType = "connection"
		event.Severity = "info"
		event.Data = map[string]any{
			"protocol":       "ssh",
			"cowrie_eventid": eventID,
		}
	}

	return &event, nil
}

// translateDionaea handles Dionaea events from T-Pot.
func (a *TPotAdapter) translateDionaea(event schema.Event, src map[string]any) (*schema.Event, error) {
	connType := getString(src, "connection_type")

	switch connType {
	case "accept":
		event.EventType = "connection"
		event.Severity = "info"
		event.Data = map[string]any{
			"dst_port": getInt(src, "dst_port"),
			"protocol": getString(src, "connection_protocol"),
		}

	default:
		event.EventType = "connection"
		event.Severity = "info"
		event.Data = map[string]any{
			"protocol":        getString(src, "connection_protocol"),
			"connection_type": connType,
		}
	}

	return &event, nil
}

// translateConpot handles Conpot ICS/SCADA honeypot events from T-Pot.
// These are particularly interesting for OT-focused deception.
func (a *TPotAdapter) translateConpot(event schema.Event, src map[string]any) (*schema.Event, error) {
	event.EventType = "connection"
	event.Severity = "medium" // ICS probing is inherently interesting
	event.Data = map[string]any{
		"protocol":   getString(src, "data_type"),
		"request":    getString(src, "request"),
		"ics_device": "conpot",
	}
	return &event, nil
}

// translateHeralding handles Heralding credential capture events.
// Heralding supports FTP, HTTP, IMAP, SSH, Telnet, POP3, SMTP, PostgreSQL, VNC.
func (a *TPotAdapter) translateHeralding(event schema.Event, src map[string]any) (*schema.Event, error) {
	event.EventType = "auth.attempt"
	event.Severity = "medium"
	event.Data = map[string]any{
		"username": getString(src, "username"),
		"password": getString(src, "password"),
		"protocol": getString(src, "protocol"),
		"dst_port": getInt(src, "dst_port"),
	}
	return &event, nil
}

// translateMailoney handles Mailoney SMTP honeypot events.
func (a *TPotAdapter) translateMailoney(event schema.Event, src map[string]any) (*schema.Event, error) {
	event.EventType = "connection"
	event.Severity = "medium"
	event.Data = map[string]any{
		"protocol":  "smtp",
		"sender":    getString(src, "sender"),
		"recipient": getString(src, "recipient"),
		"subject":   getString(src, "subject"),
		"smtp_cmd":  getString(src, "smtp_input"),
	}
	return &event, nil
}

// translateRdpy handles Rdpy RDP connection events.
func (a *TPotAdapter) translateRdpy(event schema.Event, src map[string]any) (*schema.Event, error) {
	event.EventType = "connection"
	event.Severity = "medium"
	event.Data = map[string]any{
		"protocol":    "rdp",
		"client_name": getString(src, "client_name"),
		"width":       getInt(src, "width"),
		"height":      getInt(src, "height"),
		"dst_port":    getInt(src, "dst_port"),
	}
	return &event, nil
}

// translateTanner handles Tanner/Snare web application honeypot events.
// Tanner captures web attacks including path traversals, XSS, SQLi, etc.
func (a *TPotAdapter) translateTanner(event schema.Event, src map[string]any) (*schema.Event, error) {
	event.EventType = "connection"
	event.Severity = "high"
	event.Data = map[string]any{
		"protocol":    "http",
		"path":        getString(src, "path"),
		"method":      getString(src, "method"),
		"attack_type": getString(src, "type"),
		"payload":     getString(src, "payload"),
		"user_agent":  getString(src, "user_agent"),
	}
	return &event, nil
}

// translateAdbhoney handles Android Debug Bridge honeypot events.
func (a *TPotAdapter) translateAdbhoney(event schema.Event, src map[string]any) (*schema.Event, error) {
	cmd := getString(src, "input")
	filename := getString(src, "filename")

	if filename != "" {
		event.EventType = "file.access"
		event.Severity = "high"
		event.Data = map[string]any{
			"protocol":    "adb",
			"command":     cmd,
			"filename":    filename,
			"access_type": "upload",
		}
	} else if cmd != "" {
		event.EventType = "command.exec"
		event.Severity = "high"
		event.Data = map[string]any{
			"protocol": "adb",
			"command":  cmd,
		}
	} else {
		event.EventType = "connection"
		event.Severity = "medium"
		event.Data = map[string]any{
			"protocol": "adb",
		}
	}
	return &event, nil
}

// translateElasticpot handles Elasticpot Elasticsearch probe events.
func (a *TPotAdapter) translateElasticpot(event schema.Event, src map[string]any) (*schema.Event, error) {
	event.EventType = "connection"
	event.Severity = "medium"
	event.Data = map[string]any{
		"protocol":   "http",
		"query_path": getString(src, "path"),
		"method":     getString(src, "method"),
		"honeypot":   "elasticpot",
	}
	return &event, nil
}

// translateCiscoasa handles Cisco ASA honeypot events.
func (a *TPotAdapter) translateCiscoasa(event schema.Event, src map[string]any) (*schema.Event, error) {
	event.EventType = "connection"
	event.Severity = "medium"
	event.Data = map[string]any{
		"protocol":       getString(src, "protocol"),
		"dst_port":       getInt(src, "dst_port"),
		"original_event": getString(src, "event_type"),
		"honeypot":       "ciscoasa",
	}
	return &event, nil
}

// translateCitrixhoneypot handles Citrix gateway honeypot events.
func (a *TPotAdapter) translateCitrixhoneypot(event schema.Event, src map[string]any) (*schema.Event, error) {
	event.EventType = "connection"
	event.Severity = "high"
	event.Data = map[string]any{
		"protocol":   "http",
		"path":       getString(src, "path"),
		"method":     getString(src, "method"),
		"user_agent": getString(src, "user_agent"),
		"honeypot":   "citrixhoneypot",
	}
	return &event, nil
}

// translateDicompot handles DICOM medical imaging honeypot events.
func (a *TPotAdapter) translateDicompot(event schema.Event, src map[string]any) (*schema.Event, error) {
	event.EventType = "connection"
	event.Severity = "high" // medical device probing is high severity
	event.Data = map[string]any{
		"protocol":       "dicom",
		"calling_ae":     getString(src, "calling_ae"),
		"called_ae":      getString(src, "called_ae"),
		"dst_port":       getInt(src, "dst_port"),
		"original_event": getString(src, "event_type"),
		"honeypot":       "dicompot",
	}
	return &event, nil
}

// translateMedpot handles HL7/FHIR medical protocol honeypot events.
func (a *TPotAdapter) translateMedpot(event schema.Event, src map[string]any) (*schema.Event, error) {
	event.EventType = "connection"
	event.Severity = "high" // medical protocol probing is high severity
	event.Data = map[string]any{
		"protocol": getString(src, "protocol"),
		"data":     getString(src, "data"),
		"dst_port": getInt(src, "dst_port"),
		"honeypot": "medpot",
	}
	return &event, nil
}

// translateGeneric handles any honeypot we don't have specific logic for.
// Captures what we can from common T-Pot fields.
func (a *TPotAdapter) translateGeneric(event schema.Event, src map[string]any, hpType string) (*schema.Event, error) {
	event.EventType = "connection"
	event.Severity = "info"
	event.Data = map[string]any{
		"dst_port":      getInt(src, "dst_port"),
		"honeypot_type": hpType,
	}
	return &event, nil
}

// -- Helpers -------------------------------------------------------------------

func getString(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func getInt(m map[string]any, key string) int {
	switch v := m[key].(type) {
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	default:
		return 0
	}
}
