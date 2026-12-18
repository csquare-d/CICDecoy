package output

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"
)

// SentinelConfig holds configuration for Microsoft Sentinel output
// via the Log Analytics Data Collector API.
type SentinelConfig struct {
	WorkspaceID string        // Azure Log Analytics workspace ID
	SharedKey   string        // Primary or secondary workspace key
	LogType     string        // Custom log type name, default "CICDecoy"
	Timeout     time.Duration // HTTP client timeout
}

// SentinelSink forwards events to Microsoft Sentinel using the
// HTTP Data Collector API (aka Log Analytics Data Collector API).
type SentinelSink struct {
	cfg    SentinelConfig
	client *http.Client
	url    string
	logger *slog.Logger
}

// NewSentinelSink creates a new Sentinel sink. The workspace ID and
// shared key are required; LogType defaults to "CICDecoy" and Timeout
// defaults to 30 seconds if not set.
func NewSentinelSink(cfg SentinelConfig, logger *slog.Logger) (*SentinelSink, error) {
	if cfg.WorkspaceID == "" {
		return nil, fmt.Errorf("sentinel workspace ID required")
	}
	if cfg.SharedKey == "" {
		return nil, fmt.Errorf("sentinel shared key required")
	}
	if cfg.LogType == "" {
		cfg.LogType = "CICDecoy"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}

	url := fmt.Sprintf("https://%s.ods.opinsights.azure.com/api/logs?api-version=2016-04-01", cfg.WorkspaceID)

	client := &http.Client{
		Timeout: cfg.Timeout,
		Transport: &http.Transport{
			MaxIdleConns:        10,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     60 * time.Second,
		},
	}

	return &SentinelSink{
		cfg:    cfg,
		client: client,
		url:    url,
		logger: logger.With("sink", "sentinel"),
	}, nil
}

// Send delivers a batch of records to Microsoft Sentinel as a JSON array.
// The Data Collector API accepts an array of JSON objects in a single POST.
func (s *SentinelSink) Send(records []Record) []Result {
	results := make([]Result, len(records))

	// Build a JSON array from individual record data.
	var items []json.RawMessage
	validIndices := []int{}

	for i, rec := range records {
		// Validate that each record is valid JSON before including it.
		if !json.Valid(rec.Data) {
			results[i] = Result{NATSMsg: rec.NATSMsg, Err: fmt.Errorf("invalid JSON record")}
			continue
		}
		items = append(items, json.RawMessage(rec.Data))
		validIndices = append(validIndices, i)
	}

	if len(validIndices) == 0 {
		return results
	}

	body, err := json.Marshal(items)
	if err != nil {
		for _, idx := range validIndices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: fmt.Errorf("marshal batch: %w", err)}
		}
		return results
	}

	// Build the RFC 1123 date and HMAC-SHA256 authorization signature.
	// Microsoft's Data Collector API requires the date with "GMT" (not "UTC").
	// Go's time.RFC1123 uses the timezone abbreviation (e.g. "UTC"), so we
	// use a custom format string that hardcodes "GMT".
	rfc1123Date := time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
	contentLength := strconv.Itoa(len(body))
	signature := s.buildSignature(rfc1123Date, contentLength, "POST", "application/json", "/api/logs")
	if signature == "" {
		sigErr := fmt.Errorf("failed to compute Sentinel HMAC signature (check shared key)")
		for _, idx := range validIndices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: sigErr}
		}
		return results
	}

	req, err := http.NewRequest("POST", s.url, bytes.NewReader(body))
	if err != nil {
		for _, idx := range validIndices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: err}
		}
		return results
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Log-Type", s.cfg.LogType)
	req.Header.Set("x-ms-date", rfc1123Date)
	req.Header.Set("time-generated-field", "timestamp")
	req.Header.Set("Authorization", fmt.Sprintf("SharedKey %s:%s", s.cfg.WorkspaceID, signature))

	resp, err := s.client.Do(req)
	if err != nil {
		for _, idx := range validIndices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: err}
		}
		return results
	}
	defer resp.Body.Close()
	io.ReadAll(resp.Body) // drain

	if resp.StatusCode >= 400 {
		sendErr := fmt.Errorf("sentinel returned %d", resp.StatusCode)
		s.logger.Warn("sentinel error", "status", resp.StatusCode)
		for _, idx := range validIndices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: sendErr}
		}
		return results
	}

	// The Data Collector API is all-or-nothing for a single POST.
	for _, idx := range validIndices {
		results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: nil}
	}

	return results
}

// buildSignature computes the HMAC-SHA256 authorization signature per the
// Microsoft Log Analytics Data Collector API specification.
//
// StringToSign = "POST\n{contentLength}\napplication/json\nx-ms-date:{date}\n/api/logs"
// Signature    = Base64(HMAC-SHA256(Base64Decode(sharedKey), UTF8(StringToSign)))
func (s *SentinelSink) buildSignature(date, contentLength, method, contentType, resource string) string {
	stringToSign := fmt.Sprintf("%s\n%s\n%s\nx-ms-date:%s\n%s",
		method, contentLength, contentType, date, resource)

	decodedKey, err := base64.StdEncoding.DecodeString(s.cfg.SharedKey)
	if err != nil {
		s.logger.Error("failed to decode sentinel shared key", "error", err)
		return ""
	}

	h := hmac.New(sha256.New, decodedKey)
	h.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// Close releases resources held by the Sentinel sink.
func (s *SentinelSink) Close() error {
	s.client.CloseIdleConnections()
	return nil
}
