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

// ElasticConfig holds configuration for Elasticsearch output.
type ElasticConfig struct {
	Endpoint      string // "https://elastic:9200"
	Index         string // Index name or pattern
	Username      string // Basic auth
	Password      string
	APIKey        string // Alternative to basic auth
	TLSSkipVerify bool

	// Data stream support
	DataStream     bool   // Use data stream mode (create action instead of index)
	DataStreamName string // Target data stream name, e.g. "logs-cicdecoy-default"
	ILMPolicy      string // ILM policy name
	SetupILM       bool   // Auto-create ILM policy and index template on startup
}

type ElasticsearchSink struct {
	cfg    ElasticConfig
	client *http.Client
	logger *slog.Logger
}

func NewElasticsearch(cfg ElasticConfig, logger *slog.Logger) (*ElasticsearchSink, error) {
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("elasticsearch endpoint required")
	}
	if cfg.Index == "" {
		cfg.Index = "cicdecoy-raw"
	}
	if cfg.DataStream && cfg.DataStreamName == "" {
		cfg.DataStreamName = "logs-cicdecoy-default"
	}
	if cfg.ILMPolicy == "" {
		cfg.ILMPolicy = "cicdecoy-ilm"
	}

	if os.Getenv("ALLOW_PRIVATE_ENDPOINTS") == "" {
		if err := ValidateEndpointURL(cfg.Endpoint); err != nil {
			return nil, fmt.Errorf("elasticsearch endpoint validation failed: %w", err)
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

	sink := &ElasticsearchSink{
		cfg:    cfg,
		client: client,
		logger: logger.With("sink", "elasticsearch"),
	}

	if cfg.DataStream && cfg.SetupILM {
		if err := sink.EnsureDataStream(); err != nil {
			return nil, fmt.Errorf("failed to set up data stream: %w", err)
		}
	}

	return sink, nil
}

func (e *ElasticsearchSink) Send(records []Record) []Result {
	results := make([]Result, len(records))

	// Use the Elasticsearch Bulk API for efficient batching.
	// Format: action_line\n source_line\n (NDJSON)
	var buf bytes.Buffer
	validIndices := []int{}

	for i, rec := range records {
		var action map[string]interface{}
		var docData []byte
		var err error

		if e.cfg.DataStream {
			// Data stream mode: use "create" action targeting the data stream name.
			action = map[string]interface{}{
				"create": map[string]interface{}{
					"_index": e.cfg.DataStreamName,
				},
			}
			// Ensure the document has an @timestamp field.
			docData, err = ensureAtTimestamp(rec.Data)
			if err != nil {
				results[i] = Result{NATSMsg: rec.NATSMsg, Err: fmt.Errorf("failed to ensure @timestamp: %w", err)}
				continue
			}
		} else {
			// Regular index mode: use date-based index names.
			indexName := fmt.Sprintf("%s-%s", e.cfg.Index, time.Now().UTC().Format("2006.01.02"))
			action = map[string]interface{}{
				"index": map[string]interface{}{
					"_index": indexName,
				},
			}
			docData = rec.Data
		}

		actionBytes, err := json.Marshal(action)
		if err != nil {
			results[i] = Result{NATSMsg: rec.NATSMsg, Err: err}
			continue
		}

		buf.Write(actionBytes)
		buf.WriteByte('\n')
		buf.Write(docData)
		buf.WriteByte('\n')
		validIndices = append(validIndices, i)
	}

	if len(validIndices) == 0 {
		return results
	}

	// POST to _bulk endpoint
	url := e.cfg.Endpoint + "/_bulk"
	req, err := http.NewRequest("POST", url, &buf)
	if err != nil {
		for _, idx := range validIndices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: err}
		}
		return results
	}

	req.Header.Set("Content-Type", "application/x-ndjson")

	// Auth: API key takes precedence over basic auth
	if e.cfg.APIKey != "" {
		req.Header.Set("Authorization", "ApiKey "+e.cfg.APIKey)
	} else if e.cfg.Username != "" {
		req.SetBasicAuth(e.cfg.Username, e.cfg.Password)
	}

	resp, err := e.client.Do(req)
	if err != nil {
		for _, idx := range validIndices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: err}
		}
		return results
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		e.logger.Warn("failed to read elasticsearch response body", "error", err)
		body = []byte("(unreadable)")
	}

	if resp.StatusCode >= 400 {
		sendErr := fmt.Errorf("elasticsearch bulk returned %d", resp.StatusCode)
		e.logger.Warn("elasticsearch bulk error",
			"status", resp.StatusCode,
			"body", truncateStr(string(body), 500),
		)
		for _, idx := range validIndices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: sendErr}
		}
		return results
	}

	// Parse bulk response to check for per-item errors.
	// Items contain either "index" or "create" depending on the action used.
	var bulkResp struct {
		Errors bool              `json:"errors"`
		Items  []json.RawMessage `json:"items"`
	}

	if err := json.Unmarshal(body, &bulkResp); err != nil {
		parseErr := fmt.Errorf("failed to parse bulk response: %w", err)
		e.logger.Warn("bulk response parse failed, marking records as errors",
			"error", err,
			"status", resp.StatusCode,
		)
		for _, idx := range validIndices {
			results[idx] = Result{NATSMsg: records[idx].NATSMsg, Err: parseErr}
		}
		return results
	}

	// Map per-item results back to records
	for itemIdx, recIdx := range validIndices {
		if itemIdx < len(bulkResp.Items) {
			itemResult, itemErr := parseBulkItemResult(bulkResp.Items[itemIdx])
			if itemErr != nil {
				results[recIdx] = Result{NATSMsg: records[recIdx].NATSMsg, Err: itemErr}
			} else if itemResult.Error != nil {
				results[recIdx] = Result{
					NATSMsg: records[recIdx].NATSMsg,
					Err:     fmt.Errorf("%s: %s", itemResult.Error.Type, itemResult.Error.Reason),
				}
			} else {
				results[recIdx] = Result{NATSMsg: records[recIdx].NATSMsg, Err: nil}
			}
		} else {
			results[recIdx] = Result{
				NATSMsg: records[recIdx].NATSMsg,
				Err:     fmt.Errorf("bulk response missing item at index %d", itemIdx),
			}
		}
	}

	return results
}

func (e *ElasticsearchSink) Close() error {
	e.client.CloseIdleConnections()
	return nil
}

// bulkItemResult represents a single item result from ES bulk response.
type bulkItemResult struct {
	Status int `json:"status"`
	Error  *struct {
		Type   string `json:"type"`
		Reason string `json:"reason"`
	} `json:"error,omitempty"`
}

// parseBulkItemResult extracts the result from a bulk response item,
// handling both "index" and "create" action keys.
func parseBulkItemResult(raw json.RawMessage) (*bulkItemResult, error) {
	var wrapper map[string]bulkItemResult
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, fmt.Errorf("failed to parse bulk item: %w", err)
	}
	// The item will have exactly one key: "index" or "create"
	for _, result := range wrapper {
		return &result, nil
	}
	return nil, fmt.Errorf("empty bulk response item")
}

// ensureAtTimestamp ensures the JSON document has an "@timestamp" field.
// If the document has a "timestamp" field, it copies the value to "@timestamp".
// If neither exists, it sets "@timestamp" to the current time.
func ensureAtTimestamp(data []byte) ([]byte, error) {
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	if _, ok := doc["@timestamp"]; !ok {
		if ts, ok := doc["timestamp"]; ok {
			doc["@timestamp"] = ts
		} else {
			doc["@timestamp"] = time.Now().UTC().Format(time.RFC3339Nano)
		}
		return json.Marshal(doc)
	}
	return data, nil
}

// EnsureDataStream creates the ILM policy and index template for data stream mode.
// This is idempotent — it uses PUT which overwrites existing resources.
func (e *ElasticsearchSink) EnsureDataStream() error {
	if err := e.ensureILMPolicy(); err != nil {
		return fmt.Errorf("ILM policy setup failed: %w", err)
	}
	if err := e.ensureIndexTemplate(); err != nil {
		return fmt.Errorf("index template setup failed: %w", err)
	}
	e.logger.Info("data stream setup complete",
		"ilm_policy", e.cfg.ILMPolicy,
		"data_stream", e.cfg.DataStreamName,
	)
	return nil
}

func (e *ElasticsearchSink) ensureILMPolicy() error {
	policy := map[string]interface{}{
		"policy": map[string]interface{}{
			"phases": map[string]interface{}{
				"hot": map[string]interface{}{
					"min_age": "0ms",
					"actions": map[string]interface{}{
						"rollover": map[string]interface{}{
							"max_age":            "7d",
							"max_primary_shard_size": "50gb",
						},
					},
				},
				"warm": map[string]interface{}{
					"min_age": "30d",
					"actions": map[string]interface{}{
						"shrink": map[string]interface{}{
							"number_of_shards": 1,
						},
						"forcemerge": map[string]interface{}{
							"max_num_segments": 1,
						},
					},
				},
				"delete": map[string]interface{}{
					"min_age": "90d",
					"actions": map[string]interface{}{
						"delete": map[string]interface{}{},
					},
				},
			},
		},
	}

	policyJSON, err := json.Marshal(policy)
	if err != nil {
		return err
	}

	url := fmt.Sprintf("%s/_ilm/policy/%s", e.cfg.Endpoint, e.cfg.ILMPolicy)
	return e.esPUT(url, policyJSON)
}

func (e *ElasticsearchSink) ensureIndexTemplate() error {
	tmpl := map[string]interface{}{
		"index_patterns": []string{"logs-cicdecoy-*"},
		"data_stream":    map[string]interface{}{},
		"template": map[string]interface{}{
			"settings": map[string]interface{}{
				"index.lifecycle.name": e.cfg.ILMPolicy,
			},
			"mappings": map[string]interface{}{
				"properties": map[string]interface{}{
					"@timestamp": map[string]interface{}{
						"type": "date",
					},
				},
			},
		},
	}

	tmplJSON, err := json.Marshal(tmpl)
	if err != nil {
		return err
	}

	url := fmt.Sprintf("%s/_index_template/cicdecoy-data-stream", e.cfg.Endpoint)
	return e.esPUT(url, tmplJSON)
}

// esPUT sends a PUT request to Elasticsearch with JSON body and auth headers.
func (e *ElasticsearchSink) esPUT(url string, body []byte) error {
	req, err := http.NewRequest("PUT", url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if e.cfg.APIKey != "" {
		req.Header.Set("Authorization", "ApiKey "+e.cfg.APIKey)
	} else if e.cfg.Username != "" {
		req.SetBasicAuth(e.cfg.Username, e.cfg.Password)
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("elasticsearch PUT %s returned %d: %s", url, resp.StatusCode, truncateStr(string(respBody), 500))
	}
	// Drain body on success so the connection can be reused by the pool.
	io.ReadAll(resp.Body)
	return nil
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
