package output

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"
)

// WebhookConfig holds configuration for the generic webhook output.
// This is the escape hatch — any SIEM or system that accepts HTTP
// POST with JSON/text bodies can be targeted here.
type WebhookConfig struct {
	URL           string
	Headers       map[string]string // Additional headers (e.g. auth tokens)
	TLSSkipVerify bool
	SigningKey     string // HMAC-SHA256 key for request signing (env: WEBHOOK_SIGNING_KEY)
}

type WebhookSink struct {
	cfg    WebhookConfig
	client *http.Client
	logger *slog.Logger
}

func NewWebhook(cfg WebhookConfig, logger *slog.Logger) (*WebhookSink, error) {
	if cfg.URL == "" {
		return nil, fmt.Errorf("webhook URL required")
	}

	if os.Getenv("ALLOW_PRIVATE_ENDPOINTS") == "" {
		if err := ValidateEndpointURL(cfg.URL); err != nil {
			return nil, fmt.Errorf("webhook URL validation failed: %w", err)
		}
	}

	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: cfg.TLSSkipVerify},
			MaxIdleConns:        10,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     60 * time.Second,
		},
	}

	sink := &WebhookSink{
		cfg:    cfg,
		client: client,
		logger: logger.With("sink", "webhook"),
	}

	if cfg.TLSSkipVerify {
		sink.logger.Warn("TLS certificate verification DISABLED — do not use in production")
	}

	return sink, nil
}

// sign computes an HMAC-SHA256 signature of body using the configured signing key.
// The returned string follows the GitHub webhook signature format: sha256=<hex>.
func (w *WebhookSink) sign(body []byte) string {
	mac := hmac.New(sha256.New, []byte(w.cfg.SigningKey))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Send delivers each record as an individual HTTP POST.
// Unlike Splunk HEC and Elasticsearch which have native batch APIs,
// generic webhooks don't have a standard batching mechanism.
// For high-throughput scenarios, consider using Splunk HEC or
// Elasticsearch directly instead of the webhook adapter.
func (w *WebhookSink) Send(records []Record) []Result {
	results := make([]Result, len(records))

	for i, rec := range records {
		req, err := http.NewRequest("POST", w.cfg.URL, bytes.NewReader(rec.Data))
		if err != nil {
			results[i] = Result{NATSMsg: rec.NATSMsg, Err: err}
			continue
		}

		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "cicdecoy-siem-forwarder/1.0")

		// Apply custom headers (auth tokens, API keys, etc.)
		for k, v := range w.cfg.Headers {
			req.Header.Set(k, v)
		}

		// Sign the request body with HMAC-SHA256 when a signing key is configured
		if w.cfg.SigningKey != "" {
			req.Header.Set("X-Signature-256", w.sign(rec.Data))
		}

		resp, err := w.client.Do(req)
		if err != nil {
			results[i] = Result{NATSMsg: rec.NATSMsg, Err: err}
			continue
		}
		// Drain and close in a closure so defer runs per iteration, not at function exit.
		statusCode := resp.StatusCode
		func() {
			defer resp.Body.Close()
			_, _ = io.ReadAll(resp.Body)
		}()

		if statusCode >= 400 {
			results[i] = Result{
				NATSMsg: rec.NATSMsg,
				Err:     fmt.Errorf("webhook returned %d", statusCode),
			}
			continue
		}

		results[i] = Result{NATSMsg: rec.NATSMsg, Err: nil}
	}

	return results
}

func (w *WebhookSink) Close() error {
	w.client.CloseIdleConnections()
	return nil
}
