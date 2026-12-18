package output

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"
)

// hostnameFn is a package-level function for obtaining the hostname,
// allowing tests to override it without touching os.Hostname.
var hostnameFn = os.Hostname

// ddEndpoints maps Datadog site identifiers to their Logs API intake endpoints.
var ddEndpoints = map[string]string{
	"us1": "https://http-intake.logs.datadoghq.com/api/v2/logs",
	"eu":  "https://http-intake.logs.datadoghq.eu/api/v2/logs",
	"us3": "https://http-intake.logs.us3.datadoghq.com/api/v2/logs",
	"us5": "https://http-intake.logs.us5.datadoghq.com/api/v2/logs",
	"ap1": "https://http-intake.logs.ap1.datadoghq.com/api/v2/logs",
}

// DatadogConfig holds configuration for the Datadog Logs output.
type DatadogConfig struct {
	APIKey  string        // DD API key (required)
	Site    string        // "us1", "eu", "us3", "us5", "ap1" — determines endpoint
	Source  string        // ddsource tag, default "cicdecoy"
	Service string        // service tag, default "cicdecoy"
	Tags    string        // comma-separated additional tags
	Timeout time.Duration // HTTP client timeout
}

// DatadogSink sends log entries to the Datadog Logs API.
type DatadogSink struct {
	cfg      DatadogConfig
	endpoint string
	client   *http.Client
	logger   *slog.Logger
}

// datadogEntry is a single log entry in the Datadog Logs API format.
type datadogEntry struct {
	Message  string `json:"message"`
	DDSource string `json:"ddsource"`
	DDTags   string `json:"ddtags"`
	Hostname string `json:"hostname"`
	Service  string `json:"service"`
}

// NewDatadogSink creates a new Datadog Logs sink from the given config.
func NewDatadogSink(cfg DatadogConfig, logger *slog.Logger) (*DatadogSink, error) {
	if cfg.APIKey == "" {
		return nil, fmt.Errorf("datadog API key required")
	}

	if cfg.Site == "" {
		cfg.Site = "us1"
	}
	if cfg.Source == "" {
		cfg.Source = "cicdecoy"
	}
	if cfg.Service == "" {
		cfg.Service = "cicdecoy"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}

	endpoint, ok := ddEndpoints[cfg.Site]
	if !ok {
		return nil, fmt.Errorf("unknown datadog site %q (valid: us1, eu, us3, us5, ap1)", cfg.Site)
	}

	client := &http.Client{
		Timeout: cfg.Timeout,
		Transport: &http.Transport{
			MaxIdleConns:        10,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     60 * time.Second,
		},
	}

	hostname, _ := hostnameFn()
	if hostname == "" {
		hostname = "cicdecoy"
	}

	sink := &DatadogSink{
		cfg:      cfg,
		endpoint: endpoint,
		client:   client,
		logger:   logger.With("sink", "datadog"),
	}

	sink.logger.Info("datadog sink initialized",
		"site", cfg.Site,
		"endpoint", endpoint,
		"source", cfg.Source,
		"service", cfg.Service,
		"hostname", hostname,
	)

	return sink, nil
}

// Send delivers a batch of records to the Datadog Logs API as a JSON array.
func (d *DatadogSink) Send(records []Record) []Result {
	results := make([]Result, len(records))

	hostname, _ := hostnameFn()
	if hostname == "" {
		hostname = "cicdecoy"
	}

	entries := make([]datadogEntry, 0, len(records))
	validIndices := make([]int, 0, len(records))

	for i, rec := range records {
		entry := datadogEntry{
			Message:  string(rec.Data),
			DDSource: d.cfg.Source,
			DDTags:   d.cfg.Tags,
			Hostname: hostname,
			Service:  d.cfg.Service,
		}
		entries = append(entries, entry)
		validIndices = append(validIndices, i)
	}

	if len(entries) == 0 {
		return results
	}

	payload, err := json.Marshal(entries)
	if err != nil {
		for _, idx := range validIndices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: fmt.Errorf("marshal datadog payload: %w", err)}
		}
		return results
	}

	req, err := http.NewRequestWithContext(context.Background(), "POST", d.endpoint, bytes.NewReader(payload))
	if err != nil {
		for _, idx := range validIndices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: err}
		}
		return results
	}

	req.Header.Set("DD-API-KEY", d.cfg.APIKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.client.Do(req)
	if err != nil {
		for _, idx := range validIndices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: err}
		}
		return results
	}
	defer resp.Body.Close()
	io.ReadAll(resp.Body) // drain

	if resp.StatusCode >= 400 {
		sendErr := fmt.Errorf("datadog returned %d", resp.StatusCode)
		d.logger.Warn("datadog API error", "status", resp.StatusCode)
		for _, idx := range validIndices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: sendErr}
		}
		return results
	}

	// Datadog Logs batch is all-or-nothing.
	for _, idx := range validIndices {
		results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: nil}
	}

	return results
}

// Close releases resources held by the sink.
func (d *DatadogSink) Close() error {
	d.client.CloseIdleConnections()
	return nil
}
