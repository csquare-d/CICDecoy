package output

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	os.Setenv("ALLOW_PRIVATE_ENDPOINTS", "true")
	os.Exit(m.Run())
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// ── SplunkHEC Tests ─────────────────────────────────────

func TestNewSplunkHEC_Validation(t *testing.T) {
	logger := testLogger()

	tests := []struct {
		name    string
		cfg     SplunkConfig
		wantErr string
	}{
		{
			name:    "missing endpoint",
			cfg:     SplunkConfig{Token: "tok"},
			wantErr: "splunk endpoint required",
		},
		{
			name:    "missing token",
			cfg:     SplunkConfig{Endpoint: "https://splunk:8088"},
			wantErr: "splunk HEC token required",
		},
		{
			name: "valid config",
			cfg: SplunkConfig{
				Endpoint: "https://splunk:8088",
				Token:    "test-token",
				Index:    "main",
				Source:   "test",
			},
			wantErr: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sink, err := NewSplunkHEC(tc.cfg, logger)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error = %q, want containing %q", err.Error(), tc.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if sink == nil {
					t.Fatal("sink should not be nil")
				}
				sink.Close()
			}
		})
	}
}

func TestSplunkHEC_Send(t *testing.T) {
	var mu sync.Mutex
	var receivedBodies []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		// Verify auth header
		if auth := r.Header.Get("Authorization"); auth != "Splunk test-token-123" {
			t.Errorf("auth header = %q", auth)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("content-type = %q", ct)
		}
		body, _ := io.ReadAll(r.Body)
		receivedBodies = append(receivedBodies, string(body))
		w.WriteHeader(200)
	}))
	defer server.Close()

	sink, err := NewSplunkHEC(SplunkConfig{
		Endpoint: server.URL,
		Token:    "test-token-123",
		Index:    "cicdecoy",
		Source:   "test",
	}, testLogger())
	if err != nil {
		t.Fatalf("NewSplunkHEC: %v", err)
	}
	defer sink.Close()

	records := []Record{
		{Data: []byte(`{"event_type":"command.exec","source_ip":"10.0.0.1"}`)},
		{Data: []byte(`{"event_type":"auth.success","source_ip":"10.0.0.2"}`)},
	}

	results := sink.Send(records)

	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	for i, r := range results {
		if r.Err != nil {
			t.Errorf("result[%d] error = %v", i, r.Err)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(receivedBodies) != 1 {
		t.Fatalf("expected 1 batch POST, got %d", len(receivedBodies))
	}

	// Each line should be a valid HEC event JSON
	lines := strings.Split(strings.TrimSpace(receivedBodies[0]), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines in batch, got %d", len(lines))
	}

	for i, line := range lines {
		var hecEvent map[string]interface{}
		if err := json.Unmarshal([]byte(line), &hecEvent); err != nil {
			t.Errorf("line %d is not valid JSON: %v", i, err)
			continue
		}
		if hecEvent["sourcetype"] != "cicdecoy:raw" {
			t.Errorf("line %d sourcetype = %v", i, hecEvent["sourcetype"])
		}
		if hecEvent["index"] != "cicdecoy" {
			t.Errorf("line %d index = %v", i, hecEvent["index"])
		}
	}
}

func TestSplunkHEC_Send_ServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
	}))
	defer server.Close()

	sink, err := NewSplunkHEC(SplunkConfig{
		Endpoint: server.URL,
		Token:    "tok",
		Index:    "test",
		Source:   "test",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	results := sink.Send([]Record{{Data: []byte(`{}`)}})
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Err == nil {
		t.Error("expected error for 503 response")
	}
	if !strings.Contains(results[0].Err.Error(), "503") {
		t.Errorf("error should mention status code, got: %v", results[0].Err)
	}
}

func TestSplunkHEC_Send_RetryableError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
	}))
	defer server.Close()

	sink, err := NewSplunkHEC(SplunkConfig{
		Endpoint: server.URL,
		Token:    "tok",
		Index:    "test",
		Source:   "test",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	results := sink.Send([]Record{{Data: []byte(`{}`)}})
	if results[0].Err == nil {
		t.Fatal("expected error")
	}

	var hecErr *SplunkHECError
	if ok := isHECError(results[0].Err, &hecErr); !ok {
		t.Fatalf("expected SplunkHECError, got %T", results[0].Err)
	}
	if !hecErr.Retryable {
		t.Error("5xx errors should be retryable")
	}
	if hecErr.StatusCode != 503 {
		t.Errorf("status code = %d, want 503", hecErr.StatusCode)
	}
}

func TestSplunkHEC_Send_NonRetryableError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
	}))
	defer server.Close()

	sink, err := NewSplunkHEC(SplunkConfig{
		Endpoint: server.URL,
		Token:    "tok",
		Index:    "test",
		Source:   "test",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	results := sink.Send([]Record{{Data: []byte(`{}`)}})
	if results[0].Err == nil {
		t.Fatal("expected error")
	}

	var hecErr *SplunkHECError
	if ok := isHECError(results[0].Err, &hecErr); !ok {
		t.Fatalf("expected SplunkHECError, got %T", results[0].Err)
	}
	if hecErr.Retryable {
		t.Error("4xx errors (not 429) should not be retryable")
	}
}

func TestSplunkHEC_Send_BatchChunking(t *testing.T) {
	var mu sync.Mutex
	var postCount int

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		postCount++
		w.WriteHeader(200)
	}))
	defer server.Close()

	sink, err := NewSplunkHEC(SplunkConfig{
		Endpoint:     server.URL,
		Token:        "tok",
		Index:        "test",
		Source:       "test",
		MaxBatchSize: 3,
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	// Send 7 records with MaxBatchSize=3 → expect 3 HTTP POSTs (3+3+1)
	records := make([]Record, 7)
	for i := range records {
		records[i] = Record{Data: []byte(fmt.Sprintf(`{"i":%d}`, i))}
	}

	results := sink.Send(records)

	if len(results) != 7 {
		t.Fatalf("expected 7 results, got %d", len(results))
	}
	for i, r := range results {
		if r.Err != nil {
			t.Errorf("result[%d] error = %v", i, r.Err)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if postCount != 3 {
		t.Errorf("expected 3 HTTP POSTs (chunked 3+3+1), got %d", postCount)
	}
}

func TestSplunkHEC_Send_429Retryable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(429)
	}))
	defer server.Close()

	sink, err := NewSplunkHEC(SplunkConfig{
		Endpoint: server.URL,
		Token:    "tok",
		Index:    "test",
		Source:   "test",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	results := sink.Send([]Record{{Data: []byte(`{}`)}})

	var hecErr *SplunkHECError
	if ok := isHECError(results[0].Err, &hecErr); !ok {
		t.Fatalf("expected SplunkHECError, got %T", results[0].Err)
	}
	if !hecErr.Retryable {
		t.Error("429 errors should be retryable")
	}
}

// isHECError is a helper that extracts *SplunkHECError from an error.
func isHECError(err error, target **SplunkHECError) bool {
	if e, ok := err.(*SplunkHECError); ok {
		*target = e
		return true
	}
	return false
}

// ── Elasticsearch Tests ─────────────────────────────────

func TestNewElasticsearch_Validation(t *testing.T) {
	logger := testLogger()

	tests := []struct {
		name    string
		cfg     ElasticConfig
		wantErr string
	}{
		{
			name:    "missing endpoint",
			cfg:     ElasticConfig{},
			wantErr: "elasticsearch endpoint required",
		},
		{
			name: "valid config with defaults",
			cfg: ElasticConfig{
				Endpoint: "https://elastic:9200",
			},
			wantErr: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sink, err := NewElasticsearch(tc.cfg, logger)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatal("expected error")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error = %q, want containing %q", err.Error(), tc.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if sink == nil {
					t.Fatal("sink should not be nil")
				}
				sink.Close()
			}
		})
	}
}

func TestElasticsearch_Send(t *testing.T) {
	var mu sync.Mutex
	var receivedBody string
	var receivedAuth string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		receivedAuth = r.Header.Get("Authorization")
		if ct := r.Header.Get("Content-Type"); ct != "application/x-ndjson" {
			t.Errorf("content-type = %q, want application/x-ndjson", ct)
		}
		body, _ := io.ReadAll(r.Body)
		receivedBody = string(body)

		// Return a successful bulk response
		resp := fmt.Sprintf(`{"errors":false,"items":[{"index":{"status":201}},{"index":{"status":201}}]}`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(resp))
	}))
	defer server.Close()

	sink, err := NewElasticsearch(ElasticConfig{
		Endpoint: server.URL,
		Index:    "cicdecoy-raw",
		APIKey:   "test-api-key",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	records := []Record{
		{Data: []byte(`{"event_type":"command.exec"}`)},
		{Data: []byte(`{"event_type":"auth.success"}`)},
	}

	results := sink.Send(records)

	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	for i, r := range results {
		if r.Err != nil {
			t.Errorf("result[%d] error = %v", i, r.Err)
		}
	}

	mu.Lock()
	defer mu.Unlock()

	if receivedAuth != "ApiKey test-api-key" {
		t.Errorf("auth = %q, want 'ApiKey test-api-key'", receivedAuth)
	}

	// Check NDJSON format: alternating action + source lines
	lines := strings.Split(strings.TrimSpace(receivedBody), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 NDJSON lines (2 action + 2 source), got %d", len(lines))
	}
	// First line should be an action
	var action map[string]interface{}
	if err := json.Unmarshal([]byte(lines[0]), &action); err != nil {
		t.Fatalf("first line not valid JSON: %v", err)
	}
	if _, ok := action["index"]; !ok {
		t.Error("first line should be an index action")
	}
}

func TestElasticsearch_Send_PerItemErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := `{"errors":true,"items":[{"index":{"status":201}},{"index":{"status":400,"error":{"type":"mapper_parsing_exception","reason":"bad field"}}}]}`
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(resp))
	}))
	defer server.Close()

	sink, err := NewElasticsearch(ElasticConfig{
		Endpoint: server.URL,
		Index:    "test",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	records := []Record{
		{Data: []byte(`{"ok":true}`)},
		{Data: []byte(`{"bad":true}`)},
	}

	results := sink.Send(records)

	if results[0].Err != nil {
		t.Errorf("first record should succeed, got: %v", results[0].Err)
	}
	if results[1].Err == nil {
		t.Error("second record should fail")
	}
	if results[1].Err != nil && !strings.Contains(results[1].Err.Error(), "mapper_parsing_exception") {
		t.Errorf("error should mention error type, got: %v", results[1].Err)
	}
}

func TestElasticsearch_Send_BasicAuth(t *testing.T) {
	var receivedUser, receivedPass string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedUser, receivedPass, _ = r.BasicAuth()
		w.WriteHeader(200)
		w.Write([]byte(`{"errors":false,"items":[{"index":{"status":201}}]}`))
	}))
	defer server.Close()

	sink, err := NewElasticsearch(ElasticConfig{
		Endpoint: server.URL,
		Index:    "test",
		Username: "elastic",
		Password: "changeme",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	sink.Send([]Record{{Data: []byte(`{}`)}})

	if receivedUser != "elastic" || receivedPass != "changeme" {
		t.Errorf("basic auth = %s:%s", receivedUser, receivedPass)
	}
}

// ── Elasticsearch Data Stream Tests ─────────────────────

func TestElasticsearch_DataStream_Send(t *testing.T) {
	var mu sync.Mutex
	var receivedBody string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		body, _ := io.ReadAll(r.Body)
		receivedBody = string(body)

		// Return a successful bulk response with "create" action
		resp := `{"errors":false,"items":[{"create":{"status":201}},{"create":{"status":201}}]}`
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(resp))
	}))
	defer server.Close()

	sink, err := NewElasticsearch(ElasticConfig{
		Endpoint:       server.URL,
		DataStream:     true,
		DataStreamName: "logs-cicdecoy-test",
		APIKey:         "test-key",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	records := []Record{
		{Data: []byte(`{"event_type":"command.exec","timestamp":"2026-08-19T12:00:00Z"}`)},
		{Data: []byte(`{"event_type":"auth.success"}`)},
	}

	results := sink.Send(records)

	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	for i, r := range results {
		if r.Err != nil {
			t.Errorf("result[%d] error = %v", i, r.Err)
		}
	}

	mu.Lock()
	defer mu.Unlock()

	lines := strings.Split(strings.TrimSpace(receivedBody), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 NDJSON lines (2 action + 2 source), got %d", len(lines))
	}

	// First line should be a "create" action targeting the data stream
	var action map[string]interface{}
	if err := json.Unmarshal([]byte(lines[0]), &action); err != nil {
		t.Fatalf("first line not valid JSON: %v", err)
	}
	createAction, ok := action["create"]
	if !ok {
		t.Fatal("first line should be a 'create' action, got:", action)
	}
	createMap := createAction.(map[string]interface{})
	if createMap["_index"] != "logs-cicdecoy-test" {
		t.Errorf("_index = %v, want logs-cicdecoy-test", createMap["_index"])
	}

	// First doc should have @timestamp copied from timestamp field
	var doc1 map[string]interface{}
	if err := json.Unmarshal([]byte(lines[1]), &doc1); err != nil {
		t.Fatalf("doc1 not valid JSON: %v", err)
	}
	if doc1["@timestamp"] != "2026-08-19T12:00:00Z" {
		t.Errorf("@timestamp = %v, want 2026-08-19T12:00:00Z", doc1["@timestamp"])
	}

	// Second doc should have @timestamp auto-generated (since no timestamp field)
	var doc2 map[string]interface{}
	if err := json.Unmarshal([]byte(lines[3]), &doc2); err != nil {
		t.Fatalf("doc2 not valid JSON: %v", err)
	}
	if doc2["@timestamp"] == nil {
		t.Error("second doc should have auto-generated @timestamp")
	}
}

func TestElasticsearch_DataStream_ExistingAtTimestamp(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		lines := strings.Split(strings.TrimSpace(string(body)), "\n")
		// Verify @timestamp was preserved, not overwritten
		var doc map[string]interface{}
		json.Unmarshal([]byte(lines[1]), &doc)
		if doc["@timestamp"] != "2026-01-01T00:00:00Z" {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(200)
		w.Write([]byte(`{"errors":false,"items":[{"create":{"status":201}}]}`))
	}))
	defer server.Close()

	sink, err := NewElasticsearch(ElasticConfig{
		Endpoint:       server.URL,
		DataStream:     true,
		DataStreamName: "logs-cicdecoy-default",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	records := []Record{
		{Data: []byte(`{"event_type":"test","@timestamp":"2026-01-01T00:00:00Z"}`)},
	}

	results := sink.Send(records)
	if results[0].Err != nil {
		t.Errorf("unexpected error: %v", results[0].Err)
	}
}

func TestElasticsearch_DataStream_DefaultName(t *testing.T) {
	sink, err := NewElasticsearch(ElasticConfig{
		Endpoint:   "https://elastic:9200",
		DataStream: true,
		// DataStreamName left empty — should default
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	if sink.cfg.DataStreamName != "logs-cicdecoy-default" {
		t.Errorf("DataStreamName = %q, want logs-cicdecoy-default", sink.cfg.DataStreamName)
	}
}

func TestElasticsearch_DataStream_PerItemErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := `{"errors":true,"items":[{"create":{"status":201}},{"create":{"status":400,"error":{"type":"mapper_parsing_exception","reason":"bad field"}}}]}`
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(resp))
	}))
	defer server.Close()

	sink, err := NewElasticsearch(ElasticConfig{
		Endpoint:       server.URL,
		DataStream:     true,
		DataStreamName: "logs-cicdecoy-default",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	records := []Record{
		{Data: []byte(`{"ok":true}`)},
		{Data: []byte(`{"bad":true}`)},
	}

	results := sink.Send(records)

	if results[0].Err != nil {
		t.Errorf("first record should succeed, got: %v", results[0].Err)
	}
	if results[1].Err == nil {
		t.Error("second record should fail")
	}
	if results[1].Err != nil && !strings.Contains(results[1].Err.Error(), "mapper_parsing_exception") {
		t.Errorf("error should mention error type, got: %v", results[1].Err)
	}
}

func TestElasticsearch_EnsureDataStream(t *testing.T) {
	var mu sync.Mutex
	var putPaths []string
	var putBodies []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		if r.Method == "PUT" {
			putPaths = append(putPaths, r.URL.Path)
			body, _ := io.ReadAll(r.Body)
			putBodies = append(putBodies, string(body))
			w.WriteHeader(200)
			w.Write([]byte(`{"acknowledged":true}`))
			return
		}

		// Bulk endpoint for any sends
		w.WriteHeader(200)
		w.Write([]byte(`{"errors":false,"items":[]}`))
	}))
	defer server.Close()

	sink, err := NewElasticsearch(ElasticConfig{
		Endpoint:       server.URL,
		DataStream:     true,
		DataStreamName: "logs-cicdecoy-default",
		ILMPolicy:      "cicdecoy-ilm",
		SetupILM:       true,
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	mu.Lock()
	defer mu.Unlock()

	if len(putPaths) != 2 {
		t.Fatalf("expected 2 PUT requests (ILM + template), got %d: %v", len(putPaths), putPaths)
	}

	// First PUT should be the ILM policy
	if !strings.Contains(putPaths[0], "/_ilm/policy/cicdecoy-ilm") {
		t.Errorf("first PUT path = %q, want ILM policy path", putPaths[0])
	}

	// Verify ILM policy body contains expected phases
	var ilmBody map[string]interface{}
	if err := json.Unmarshal([]byte(putBodies[0]), &ilmBody); err != nil {
		t.Fatalf("ILM body not valid JSON: %v", err)
	}
	policy := ilmBody["policy"].(map[string]interface{})
	phases := policy["phases"].(map[string]interface{})
	if _, ok := phases["hot"]; !ok {
		t.Error("ILM policy missing 'hot' phase")
	}
	if _, ok := phases["warm"]; !ok {
		t.Error("ILM policy missing 'warm' phase")
	}
	if _, ok := phases["delete"]; !ok {
		t.Error("ILM policy missing 'delete' phase")
	}

	// Second PUT should be the index template
	if !strings.Contains(putPaths[1], "/_index_template/cicdecoy-data-stream") {
		t.Errorf("second PUT path = %q, want index template path", putPaths[1])
	}

	// Verify template body
	var tmplBody map[string]interface{}
	if err := json.Unmarshal([]byte(putBodies[1]), &tmplBody); err != nil {
		t.Fatalf("template body not valid JSON: %v", err)
	}
	if _, ok := tmplBody["data_stream"]; !ok {
		t.Error("template missing 'data_stream' field")
	}
	patterns := tmplBody["index_patterns"].([]interface{})
	if len(patterns) == 0 || patterns[0] != "logs-cicdecoy-*" {
		t.Errorf("index_patterns = %v, want [logs-cicdecoy-*]", patterns)
	}
}

func TestEnsureAtTimestamp(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantField string // expected @timestamp value, or "" to just check it exists
	}{
		{
			name:      "copies from timestamp field",
			input:     `{"event":"test","timestamp":"2026-08-19T12:00:00Z"}`,
			wantField: "2026-08-19T12:00:00Z",
		},
		{
			name:      "preserves existing @timestamp",
			input:     `{"event":"test","@timestamp":"2026-01-01T00:00:00Z"}`,
			wantField: "2026-01-01T00:00:00Z",
		},
		{
			name:      "generates @timestamp when missing",
			input:     `{"event":"test"}`,
			wantField: "", // just check it exists
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := ensureAtTimestamp([]byte(tc.input))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			var doc map[string]interface{}
			if err := json.Unmarshal(result, &doc); err != nil {
				t.Fatalf("result not valid JSON: %v", err)
			}
			ts, ok := doc["@timestamp"]
			if !ok {
				t.Fatal("@timestamp field missing from result")
			}
			if tc.wantField != "" && ts != tc.wantField {
				t.Errorf("@timestamp = %v, want %v", ts, tc.wantField)
			}
		})
	}
}

// ── Webhook Tests ───────────────────────────────────────

func TestNewWebhook_Validation(t *testing.T) {
	logger := testLogger()

	_, err := NewWebhook(WebhookConfig{}, logger)
	if err == nil {
		t.Fatal("expected error for empty URL")
	}
	if !strings.Contains(err.Error(), "webhook URL required") {
		t.Errorf("error = %q", err.Error())
	}

	sink, err := NewWebhook(WebhookConfig{URL: "https://example.com/hook"}, logger)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	sink.Close()
}

func TestWebhook_Send(t *testing.T) {
	var mu sync.Mutex
	var receivedBodies []string
	var receivedHeaders http.Header

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		receivedHeaders = r.Header.Clone()
		body, _ := io.ReadAll(r.Body)
		receivedBodies = append(receivedBodies, string(body))
		w.WriteHeader(200)
	}))
	defer server.Close()

	sink, err := NewWebhook(WebhookConfig{
		URL: server.URL,
		Headers: map[string]string{
			"X-API-Key":    "secret123",
			"X-Custom":     "value",
		},
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	records := []Record{
		{Data: []byte(`{"event":"one"}`)},
		{Data: []byte(`{"event":"two"}`)},
	}

	results := sink.Send(records)

	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	for i, r := range results {
		if r.Err != nil {
			t.Errorf("result[%d] error = %v", i, r.Err)
		}
	}

	mu.Lock()
	defer mu.Unlock()

	// Webhook sends individual POSTs, not batched
	if len(receivedBodies) != 2 {
		t.Fatalf("expected 2 POSTs (one per record), got %d", len(receivedBodies))
	}

	// Check custom headers
	if receivedHeaders.Get("X-API-Key") != "secret123" {
		t.Errorf("X-API-Key = %q", receivedHeaders.Get("X-API-Key"))
	}
	if receivedHeaders.Get("User-Agent") != "cicdecoy-siem-forwarder/1.0" {
		t.Errorf("User-Agent = %q", receivedHeaders.Get("User-Agent"))
	}
}

func TestWebhook_Send_ServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer server.Close()

	sink, err := NewWebhook(WebhookConfig{URL: server.URL}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	results := sink.Send([]Record{{Data: []byte(`{}`)}})
	if results[0].Err == nil {
		t.Error("expected error for 500 response")
	}
	if !strings.Contains(results[0].Err.Error(), "500") {
		t.Errorf("error = %v", results[0].Err)
	}
}

// ── Syslog Tests ────────────────────────────────────────

func TestNewSyslog_Defaults(t *testing.T) {
	// Start a TCP listener for the syslog sink to connect to
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	defer listener.Close()

	// Accept connections in background
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	sink, err := NewSyslog(SyslogConfig{
		Endpoint: listener.Addr().String(),
	}, testLogger())
	if err != nil {
		t.Fatalf("NewSyslog error: %v", err)
	}
	defer sink.Close()

	// Verify defaults were applied
	if sink.cfg.Protocol != "tcp" {
		t.Errorf("protocol = %q, want tcp", sink.cfg.Protocol)
	}
	if sink.cfg.Facility != "local0" {
		t.Errorf("facility = %q, want local0", sink.cfg.Facility)
	}
}

func TestSyslog_Send(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var mu sync.Mutex
	var received []string

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 8192)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					mu.Lock()
					received = append(received, string(buf[:n]))
					mu.Unlock()
				}
			}(conn)
		}
	}()

	sink, err := NewSyslog(SyslogConfig{
		Endpoint: listener.Addr().String(),
		Protocol: "tcp",
		Facility: "local1",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	records := []Record{
		{Data: []byte(`{"event_type":"command.exec","source_ip":"10.0.0.1"}`)},
	}

	results := sink.Send(records)

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Err != nil {
		t.Errorf("result error = %v", results[0].Err)
	}

	// Give the TCP receiver time to read
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()

	if len(received) == 0 {
		t.Fatal("no data received by syslog listener")
	}

	msg := received[0]
	// Should be RFC 5424 format with facility*8+6 priority
	// local1 = 17, so priority = 17*8+6 = 142
	if !strings.HasPrefix(msg, "<142>1 ") {
		t.Errorf("syslog message should start with <142>1, got: %s", msg[:min(len(msg), 50)])
	}
	if !strings.Contains(msg, "cicdecoy") {
		t.Errorf("syslog message should contain 'cicdecoy': %s", msg)
	}
	if !strings.Contains(msg, "command.exec") {
		t.Errorf("syslog message should contain event data: %s", msg)
	}
}

func TestFacilityCode(t *testing.T) {
	tests := []struct {
		facility string
		want     int
	}{
		{"local0", 16},
		{"local1", 17},
		{"local7", 23},
		{"LOCAL0", 16}, // case insensitive
		{"invalid", 16}, // default
		{"", 16},
	}

	for _, tc := range tests {
		t.Run(tc.facility, func(t *testing.T) {
			got := facilityCode(tc.facility)
			if got != tc.want {
				t.Errorf("facilityCode(%q) = %d, want %d", tc.facility, got, tc.want)
			}
		})
	}
}

func TestTruncateStr(t *testing.T) {
	tests := []struct {
		name string
		s    string
		max  int
		want string
	}{
		{"short", "hello", 10, "hello"},
		{"exact", "hello", 5, "hello"},
		{"long", "hello world", 5, "hello..."},
		{"empty", "", 5, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := truncateStr(tc.s, tc.max)
			if got != tc.want {
				t.Errorf("truncateStr(%q, %d) = %q, want %q", tc.s, tc.max, got, tc.want)
			}
		})
	}
}

// ── Sentinel Tests ─────────────────────────────────────

func TestNewSentinelSink_Validation(t *testing.T) {
	logger := testLogger()

	tests := []struct {
		name    string
		cfg     SentinelConfig
		wantErr string
	}{
		{
			name:    "missing workspace ID",
			cfg:     SentinelConfig{SharedKey: "dGVzdGtleQ=="},
			wantErr: "sentinel workspace ID required",
		},
		{
			name:    "missing shared key",
			cfg:     SentinelConfig{WorkspaceID: "ws-123"},
			wantErr: "sentinel shared key required",
		},
		{
			name: "valid config",
			cfg: SentinelConfig{
				WorkspaceID: "ws-123",
				SharedKey:   "dGVzdGtleQ==",
			},
			wantErr: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sink, err := NewSentinelSink(tc.cfg, logger)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error = %q, want containing %q", err.Error(), tc.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if sink == nil {
					t.Fatal("sink should not be nil")
				}
				sink.Close()
			}
		})
	}
}

func TestNewSentinelSink_Defaults(t *testing.T) {
	sink, err := NewSentinelSink(SentinelConfig{
		WorkspaceID: "ws-123",
		SharedKey:   "dGVzdGtleQ==",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	if sink.cfg.LogType != "CICDecoy" {
		t.Errorf("LogType = %q, want CICDecoy", sink.cfg.LogType)
	}
	if sink.cfg.Timeout != 30*time.Second {
		t.Errorf("Timeout = %v, want 30s", sink.cfg.Timeout)
	}
	expectedURL := "https://ws-123.ods.opinsights.azure.com/api/logs?api-version=2016-04-01"
	if sink.url != expectedURL {
		t.Errorf("url = %q, want %q", sink.url, expectedURL)
	}
}

func TestSentinel_Send(t *testing.T) {
	var mu sync.Mutex
	var receivedBody string
	var receivedHeaders http.Header

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		receivedHeaders = r.Header.Clone()
		body, _ := io.ReadAll(r.Body)
		receivedBody = string(body)
		w.WriteHeader(200)
	}))
	defer server.Close()

	// Use a known base64-encoded key for testing
	testKey := base64.StdEncoding.EncodeToString([]byte("test-signing-key-1234567890abcdef"))

	sink, err := NewSentinelSink(SentinelConfig{
		WorkspaceID: "ws-test",
		SharedKey:   testKey,
		LogType:     "TestLog",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	// Override the URL to point to our test server
	sink.url = server.URL

	records := []Record{
		{Data: []byte(`{"event_type":"command.exec","source_ip":"10.0.0.1"}`)},
		{Data: []byte(`{"event_type":"auth.success","source_ip":"10.0.0.2"}`)},
	}

	results := sink.Send(records)

	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	for i, r := range results {
		if r.Err != nil {
			t.Errorf("result[%d] error = %v", i, r.Err)
		}
	}

	mu.Lock()
	defer mu.Unlock()

	// Verify the body is a JSON array
	var items []json.RawMessage
	if err := json.Unmarshal([]byte(receivedBody), &items); err != nil {
		t.Fatalf("body is not a valid JSON array: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 items in array, got %d", len(items))
	}

	// Verify required headers
	if receivedHeaders.Get("Content-Type") != "application/json" {
		t.Errorf("Content-Type = %q", receivedHeaders.Get("Content-Type"))
	}
	if receivedHeaders.Get("Log-Type") != "TestLog" {
		t.Errorf("Log-Type = %q", receivedHeaders.Get("Log-Type"))
	}
	if receivedHeaders.Get("X-Ms-Date") == "" {
		t.Error("x-ms-date header missing")
	}
	if receivedHeaders.Get("Time-Generated-Field") != "timestamp" {
		t.Errorf("time-generated-field = %q", receivedHeaders.Get("Time-Generated-Field"))
	}

	auth := receivedHeaders.Get("Authorization")
	if !strings.HasPrefix(auth, "SharedKey ws-test:") {
		t.Errorf("Authorization = %q, want prefix 'SharedKey ws-test:'", auth)
	}
}

func TestSentinel_Send_ServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
	}))
	defer server.Close()

	testKey := base64.StdEncoding.EncodeToString([]byte("test-key"))

	sink, err := NewSentinelSink(SentinelConfig{
		WorkspaceID: "ws-test",
		SharedKey:   testKey,
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	sink.url = server.URL

	results := sink.Send([]Record{{Data: []byte(`{}`)}})
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Err == nil {
		t.Error("expected error for 403 response")
	}
	if !strings.Contains(results[0].Err.Error(), "403") {
		t.Errorf("error should mention status code, got: %v", results[0].Err)
	}
}

func TestSentinel_Send_InvalidJSON(t *testing.T) {
	testKey := base64.StdEncoding.EncodeToString([]byte("test-key"))

	sink, err := NewSentinelSink(SentinelConfig{
		WorkspaceID: "ws-test",
		SharedKey:   testKey,
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	records := []Record{
		{Data: []byte(`not valid json`)},
		{Data: []byte(`{"valid": true}`)},
	}

	// Use a server that accepts the valid record
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer server.Close()
	sink.url = server.URL

	results := sink.Send(records)

	if results[0].Err == nil {
		t.Error("expected error for invalid JSON record")
	}
	if !strings.Contains(results[0].Err.Error(), "invalid JSON") {
		t.Errorf("error = %v", results[0].Err)
	}
	if results[1].Err != nil {
		t.Errorf("valid record should succeed, got: %v", results[1].Err)
	}
}

func TestSentinel_BuildSignature(t *testing.T) {
	// Use a known key and verify the signature is deterministic and non-empty.
	testKey := base64.StdEncoding.EncodeToString([]byte("test-signing-key-1234567890abcdef"))

	sink, err := NewSentinelSink(SentinelConfig{
		WorkspaceID: "ws-test",
		SharedKey:   testKey,
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	date := "Tue, 19 Aug 2026 12:00:00 GMT"
	sig1 := sink.buildSignature(date, "100", "POST", "application/json", "/api/logs")
	sig2 := sink.buildSignature(date, "100", "POST", "application/json", "/api/logs")

	if sig1 == "" {
		t.Fatal("signature should not be empty")
	}
	if sig1 != sig2 {
		t.Error("signature should be deterministic")
	}

	// Different content length should produce a different signature
	sig3 := sink.buildSignature(date, "200", "POST", "application/json", "/api/logs")
	if sig1 == sig3 {
		t.Error("different content length should produce different signature")
	}
}

// ── Datadog Tests ──────────────────────────────────────

func TestNewDatadogSink_Validation(t *testing.T) {
	logger := testLogger()

	tests := []struct {
		name    string
		cfg     DatadogConfig
		wantErr string
	}{
		{
			name:    "missing API key",
			cfg:     DatadogConfig{},
			wantErr: "datadog API key required",
		},
		{
			name:    "invalid site",
			cfg:     DatadogConfig{APIKey: "key123", Site: "mars"},
			wantErr: "unknown datadog site",
		},
		{
			name: "valid config defaults",
			cfg: DatadogConfig{
				APIKey: "key123",
			},
			wantErr: "",
		},
		{
			name: "valid config explicit site",
			cfg: DatadogConfig{
				APIKey: "key123",
				Site:   "eu",
			},
			wantErr: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sink, err := NewDatadogSink(tc.cfg, logger)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error = %q, want containing %q", err.Error(), tc.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if sink == nil {
					t.Fatal("sink should not be nil")
				}
				sink.Close()
			}
		})
	}
}

func TestDatadog_Send(t *testing.T) {
	// Override hostname for deterministic test output
	origHostname := hostnameFn
	hostnameFn = func() (string, error) { return "test-host", nil }
	defer func() { hostnameFn = origHostname }()

	var mu sync.Mutex
	var receivedBody string
	var receivedAPIKey string
	var receivedContentType string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		receivedAPIKey = r.Header.Get("DD-API-KEY")
		receivedContentType = r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		receivedBody = string(body)
		w.WriteHeader(202)
	}))
	defer server.Close()

	// Temporarily override the endpoint map so we can point to the test server
	origEndpoint := ddEndpoints["us1"]
	ddEndpoints["us1"] = server.URL
	defer func() { ddEndpoints["us1"] = origEndpoint }()

	sink, err := NewDatadogSink(DatadogConfig{
		APIKey:  "test-dd-key",
		Site:    "us1",
		Source:  "cicdecoy",
		Service: "cicdecoy",
		Tags:    "env:test,team:security",
	}, testLogger())
	if err != nil {
		t.Fatalf("NewDatadogSink: %v", err)
	}
	defer sink.Close()

	records := []Record{
		{Data: []byte(`{"event_type":"command.exec","source_ip":"10.0.0.1"}`)},
		{Data: []byte(`{"event_type":"auth.success","source_ip":"10.0.0.2"}`)},
	}

	results := sink.Send(records)

	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	for i, r := range results {
		if r.Err != nil {
			t.Errorf("result[%d] error = %v", i, r.Err)
		}
	}

	mu.Lock()
	defer mu.Unlock()

	if receivedAPIKey != "test-dd-key" {
		t.Errorf("DD-API-KEY = %q, want test-dd-key", receivedAPIKey)
	}
	if receivedContentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", receivedContentType)
	}

	// Parse the JSON array
	var entries []datadogEntry
	if err := json.Unmarshal([]byte(receivedBody), &entries); err != nil {
		t.Fatalf("failed to parse body as JSON array: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries in batch, got %d", len(entries))
	}

	for i, entry := range entries {
		if entry.DDSource != "cicdecoy" {
			t.Errorf("entry[%d] ddsource = %q", i, entry.DDSource)
		}
		if entry.Service != "cicdecoy" {
			t.Errorf("entry[%d] service = %q", i, entry.Service)
		}
		if entry.Hostname != "test-host" {
			t.Errorf("entry[%d] hostname = %q", i, entry.Hostname)
		}
		if entry.DDTags != "env:test,team:security" {
			t.Errorf("entry[%d] ddtags = %q", i, entry.DDTags)
		}
		if entry.Message == "" {
			t.Errorf("entry[%d] message is empty", i)
		}
	}
}

func TestDatadog_Send_ServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
	}))
	defer server.Close()

	origEndpoint := ddEndpoints["us1"]
	ddEndpoints["us1"] = server.URL
	defer func() { ddEndpoints["us1"] = origEndpoint }()

	sink, err := NewDatadogSink(DatadogConfig{
		APIKey: "bad-key",
		Site:   "us1",
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	results := sink.Send([]Record{{Data: []byte(`{}`)}})
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Err == nil {
		t.Error("expected error for 403 response")
	}
	if !strings.Contains(results[0].Err.Error(), "403") {
		t.Errorf("error should mention status code, got: %v", results[0].Err)
	}
}

func TestDatadog_SiteEndpoints(t *testing.T) {
	logger := testLogger()

	sites := []struct {
		site     string
		wantHost string
	}{
		{"us1", "datadoghq.com"},
		{"eu", "datadoghq.eu"},
		{"us3", "us3.datadoghq.com"},
		{"us5", "us5.datadoghq.com"},
		{"ap1", "ap1.datadoghq.com"},
	}

	for _, tc := range sites {
		t.Run(tc.site, func(t *testing.T) {
			sink, err := NewDatadogSink(DatadogConfig{
				APIKey: "key",
				Site:   tc.site,
			}, logger)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !strings.Contains(sink.endpoint, tc.wantHost) {
				t.Errorf("endpoint = %q, want containing %q", sink.endpoint, tc.wantHost)
			}
			sink.Close()
		})
	}
}
