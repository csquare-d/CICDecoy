package output

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"
)

// DefaultSplunkBatchSize is the maximum number of events per HTTP POST.
// Splunk HEC has a default content-length limit of ~1 MB; keeping batches
// bounded prevents oversized payloads that would be rejected.
const DefaultSplunkBatchSize = 200

// SplunkConfig holds configuration for Splunk HEC output.
type SplunkConfig struct {
	Endpoint      string // "https://splunk:8088"
	Token         string // HEC token
	Index         string // Target index
	Source        string // Source identifier
	TLSSkipVerify bool
	MaxBatchSize  int // Max events per HTTP POST (0 = DefaultSplunkBatchSize)
}

type SplunkHECSink struct {
	cfg          SplunkConfig
	client       *http.Client
	url          string
	logger       *slog.Logger
	maxBatchSize int
}

func NewSplunkHEC(cfg SplunkConfig, logger *slog.Logger) (*SplunkHECSink, error) {
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("splunk endpoint required")
	}
	if cfg.Token == "" {
		return nil, fmt.Errorf("splunk HEC token required")
	}

	if os.Getenv("ALLOW_PRIVATE_ENDPOINTS") == "" {
		if err := ValidateEndpointURL(cfg.Endpoint); err != nil {
			return nil, fmt.Errorf("splunk endpoint validation failed: %w", err)
		}
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: cfg.TLSSkipVerify},
			MaxIdleConns:        10,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     60 * time.Second,
		},
	}

	maxBatch := cfg.MaxBatchSize
	if maxBatch <= 0 {
		maxBatch = DefaultSplunkBatchSize
	}

	sink := &SplunkHECSink{
		cfg:          cfg,
		client:       client,
		url:          cfg.Endpoint + "/services/collector/event",
		logger:       logger.With("sink", "splunk_hec"),
		maxBatchSize: maxBatch,
	}

	if cfg.TLSSkipVerify {
		sink.logger.Warn("TLS certificate verification DISABLED — do not use in production")
	}

	return sink, nil
}

// Send delivers records to Splunk HEC using newline-delimited JSON batching.
// Large record sets are chunked into sub-batches of maxBatchSize to stay
// within Splunk's content-length limits. Errors are tagged as retryable
// (5xx / 429) or permanent (4xx) so the consumer can make informed retry
// decisions.
func (s *SplunkHECSink) Send(records []Record) []Result {
	results := make([]Result, len(records))

	// Pre-serialize all records into HEC JSON payloads.
	type serialized struct {
		index   int
		payload []byte
	}
	var valid []serialized

	for i, rec := range records {
		hecEvent := map[string]interface{}{
			"event":      json.RawMessage(rec.Data),
			"sourcetype": "cicdecoy:raw",
			"source":     s.cfg.Source,
			"index":      s.cfg.Index,
		}

		payload, err := json.Marshal(hecEvent)
		if err != nil {
			results[i] = Result{NATSMsg: rec.NATSMsg, Err: fmt.Errorf("marshal HEC event: %w", err)}
			continue
		}

		valid = append(valid, serialized{index: i, payload: payload})
	}

	if len(valid) == 0 {
		return results
	}

	// Chunk into sub-batches of maxBatchSize and send each chunk
	// as a single HTTP POST with newline-delimited JSON.
	for start := 0; start < len(valid); start += s.maxBatchSize {
		end := start + s.maxBatchSize
		if end > len(valid) {
			end = len(valid)
		}
		chunk := valid[start:end]

		// Build parallel slices for sendBatch.
		indices := make([]int, len(chunk))
		payloads := make([][]byte, len(chunk))
		for j, item := range chunk {
			indices[j] = item.index
			payloads[j] = item.payload
		}

		s.sendBatch(records, indices, payloads, results)
	}

	return results
}

// sendBatch posts a single newline-delimited JSON batch to Splunk HEC
// and writes per-record results.
func (s *SplunkHECSink) sendBatch(records []Record, indices []int, payloads [][]byte, results []Result) {
	var buf bytes.Buffer
	for _, p := range payloads {
		buf.Write(p)
		buf.WriteByte('\n')
	}

	req, err := http.NewRequest("POST", s.url, &buf)
	if err != nil {
		for _, idx := range indices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: err}
		}
		return
	}

	req.Header.Set("Authorization", "Splunk "+s.cfg.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		for _, idx := range indices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: err}
		}
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode >= 400 {
		retryable := resp.StatusCode >= 500 || resp.StatusCode == 429
		sendErr := &SplunkHECError{
			StatusCode: resp.StatusCode,
			Body:       string(body),
			Retryable:  retryable,
		}
		s.logger.Warn("splunk HEC error",
			"status", resp.StatusCode,
			"retryable", retryable,
			"batch_size", len(indices),
		)
		for _, idx := range indices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: sendErr}
		}
		return
	}

	// Splunk HEC batch is all-or-nothing — if it accepted the POST,
	// all events in the batch were ingested.
	for _, idx := range indices {
		results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: nil}
	}
}

func (s *SplunkHECSink) Close() error {
	s.client.CloseIdleConnections()
	return nil
}

// SplunkHECError is a structured error returned by the Splunk HEC sink.
// The Retryable field indicates whether the consumer should retry (5xx, 429)
// or treat the error as permanent (4xx).
type SplunkHECError struct {
	StatusCode int
	Body       string
	Retryable  bool
}

func (e *SplunkHECError) Error() string {
	return fmt.Sprintf("splunk HEC returned %d", e.StatusCode)
}
