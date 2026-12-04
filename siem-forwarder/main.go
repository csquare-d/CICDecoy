// CI/CDecoy — SIEM Forwarder
//
// Lightweight service that consumes raw events from NATS JetStream
// and forwards them to external SIEMs without enrichment. This is
// the "raw export" path — an alternative (or complement) to the
// full CTI enrichment pipeline.
//
// Supports multiple output formats (JSON, CEF, LEEF, ECS) and
// multiple SIEM targets (Syslog, Splunk HEC, Elasticsearch, Webhook).
//
// Each JetStream stream gets its own durable consumer with independent
// cursor tracking. The CTI pipeline's consumers are completely separate —
// both can run simultaneously without interference.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cicdecoy/siem-forwarder/formatter"
	"github.com/cicdecoy/siem-forwarder/output"
)

// Config holds all forwarder configuration, populated from env vars.
type Config struct {
	// NATS connection
	NATSUrl string

	// Streams to consume from — each gets its own pull subscription.
	// Format: "STREAM_NAME:CONSUMER_NAME"
	// e.g. "DECOY_EVENTS:siem-forwarder,ALERTS:siem-alert-forwarder,FALCO_ALERTS:siem-falco-forwarder"
	Streams []StreamConfig

	// Output format for events
	Format string // "json" | "cef" | "leef" | "ecs"

	// SIEM target
	SIEMType string // "syslog" | "splunk_hec" | "elastic" | "webhook" | "sentinel" | "datadog"

	// Syslog settings
	SyslogEndpoint string // "host:port"
	SyslogProtocol string // "tcp" | "udp"
	SyslogFacility string // "local0" through "local7"

	// Splunk HEC settings
	SplunkEndpoint string // "https://splunk:8088"
	SplunkToken    string
	SplunkIndex    string
	SplunkSource   string

	// Elasticsearch settings
	ElasticEndpoint       string // "https://elastic:9200"
	ElasticIndex          string
	ElasticUsername        string
	ElasticPassword        string
	ElasticAPIKey          string
	ElasticDataStream      bool
	ElasticDataStreamName  string
	ElasticILMPolicy       string
	ElasticSetupILM        bool

	// Webhook settings
	WebhookURL     string
	WebhookHeaders map[string]string

	// Sentinel settings
	SentinelWorkspaceID string
	SentinelSharedKey   string
	SentinelLogType     string

	// Datadog settings
	DatadogAPIKey  string
	DatadogSite    string
	DatadogSource  string
	DatadogService string
	DatadogTags    string

	// TLS
	TLSSkipVerify bool

	// Operational
	BatchSize    int
	FlushInterval time.Duration
	LogLevel     string

	// Resilience
	MaxRetries       int
	RetryBaseBackoff time.Duration
	RetryMaxBackoff  time.Duration
	CBFailThreshold  int
	CBSuccThreshold  int
	CBOpenTimeout    time.Duration
	DLQSubject       string
}

type StreamConfig struct {
	Stream   string
	Consumer string
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: parseLogLevel(envOr("LOG_LEVEL", "info")),
	}))

	cfg := loadConfig()

	logger.Info("siem-forwarder starting",
		"nats_url", cfg.NATSUrl,
		"streams", len(cfg.Streams),
		"format", cfg.Format,
		"siem_type", cfg.SIEMType,
		"batch_size", cfg.BatchSize,
		"flush_interval", cfg.FlushInterval,
		"max_retries", cfg.MaxRetries,
		"circuit_breaker_threshold", cfg.CBFailThreshold,
		"dlq_subject", cfg.DLQSubject,
	)

	// ── Credential validation ────────────────────────
	if cfg.SIEMType == "splunk_hec" && cfg.SplunkToken == "" {
		logger.Error("SPLUNK_HEC_TOKEN is required when SIEM_TYPE=splunk_hec")
		os.Exit(1)
	}
	if cfg.SIEMType == "elastic" && cfg.ElasticAPIKey == "" && cfg.ElasticPassword == "" {
		logger.Error("Elasticsearch requires ELASTIC_API_KEY or ELASTIC_PASSWORD when SIEM_TYPE=elastic")
		os.Exit(1)
	}
	if cfg.SIEMType == "datadog" && cfg.DatadogAPIKey == "" {
		logger.Error("SIEM_DATADOG_API_KEY is required when SIEM_TYPE=datadog")
		os.Exit(1)
	}
	if cfg.SIEMType == "sentinel" && (cfg.SentinelWorkspaceID == "" || cfg.SentinelSharedKey == "") {
		logger.Error("SIEM_SENTINEL_WORKSPACE_ID and SIEM_SENTINEL_SHARED_KEY are required when SIEM_TYPE=sentinel")
		os.Exit(1)
	}
	if cfg.TLSSkipVerify {
		logger.Warn("WARNING: TLS_SKIP_VERIFY=true — certificate validation disabled.")
		logger.Warn("WARNING: This is insecure and should ONLY be used for development.")
		logger.Warn("WARNING: Set TLS_SKIP_VERIFY=false for production deployments.")
	}

	// ── Build the formatter ───────────────────────────
	var fmtr formatter.Formatter
	switch cfg.Format {
	case "json":
		fmtr = formatter.NewJSON()
	case "cef":
		fmtr = formatter.NewCEF()
	case "leef":
		fmtr = formatter.NewLEEF()
	case "ecs":
		fmtr = formatter.NewECS()
	default:
		logger.Error("unknown output format", "format", cfg.Format)
		os.Exit(1)
	}

	// ── Build the output sink ─────────────────────────
	var sink output.Sink
	var err error

	switch cfg.SIEMType {
	case "syslog":
		sink, err = output.NewSyslog(output.SyslogConfig{
			Endpoint: cfg.SyslogEndpoint,
			Protocol: cfg.SyslogProtocol,
			Facility: cfg.SyslogFacility,
		}, logger)

	case "splunk_hec":
		sink, err = output.NewSplunkHEC(output.SplunkConfig{
			Endpoint:      cfg.SplunkEndpoint,
			Token:         cfg.SplunkToken,
			Index:         cfg.SplunkIndex,
			Source:        cfg.SplunkSource,
			TLSSkipVerify: cfg.TLSSkipVerify,
		}, logger)

	case "elastic":
		sink, err = output.NewElasticsearch(output.ElasticConfig{
			Endpoint:       cfg.ElasticEndpoint,
			Index:          cfg.ElasticIndex,
			Username:       cfg.ElasticUsername,
			Password:       cfg.ElasticPassword,
			APIKey:         cfg.ElasticAPIKey,
			TLSSkipVerify:  cfg.TLSSkipVerify,
			DataStream:     cfg.ElasticDataStream,
			DataStreamName: cfg.ElasticDataStreamName,
			ILMPolicy:      cfg.ElasticILMPolicy,
			SetupILM:       cfg.ElasticSetupILM,
		}, logger)

	case "webhook":
		sink, err = output.NewWebhook(output.WebhookConfig{
			URL:           cfg.WebhookURL,
			Headers:       cfg.WebhookHeaders,
			TLSSkipVerify: cfg.TLSSkipVerify,
		}, logger)

	case "sentinel":
		sink, err = output.NewSentinelSink(output.SentinelConfig{
			WorkspaceID: cfg.SentinelWorkspaceID,
			SharedKey:   cfg.SentinelSharedKey,
			LogType:     cfg.SentinelLogType,
		}, logger)

	case "datadog":
		sink, err = output.NewDatadogSink(output.DatadogConfig{
			APIKey:  cfg.DatadogAPIKey,
			Site:    cfg.DatadogSite,
			Source:  cfg.DatadogSource,
			Service: cfg.DatadogService,
			Tags:    cfg.DatadogTags,
		}, logger)

	default:
		logger.Error("unknown SIEM type", "siem_type", cfg.SIEMType)
		os.Exit(1)
	}

	if err != nil {
		logger.Error("failed to create output sink", "error", err)
		os.Exit(1)
	}
	defer sink.Close()

	// ── Build the event filter ───────────────────────
	filter := NewEventFilter(FilterConfig{
		MinSeverity:   envOr("SIEM_FILTER_MIN_SEVERITY", "info"),
		IncludeTypes:  splitCSV(os.Getenv("SIEM_FILTER_INCLUDE_TYPES")),
		ExcludeTypes:  splitCSV(os.Getenv("SIEM_FILTER_EXCLUDE_TYPES")),
		IncludeDecoys: splitCSV(os.Getenv("SIEM_FILTER_INCLUDE_DECOYS")),
		ExcludeDecoys: splitCSV(os.Getenv("SIEM_FILTER_EXCLUDE_DECOYS")),
	})

	logger.Info("event filter configured",
		"min_severity", filter.MinSeverity,
		"include_types", filter.IncludeTypes,
		"exclude_types", filter.ExcludeTypes,
		"include_decoys", filter.IncludeDecoys,
		"exclude_decoys", filter.ExcludeDecoys,
	)

	// ── Build and run the consumer ────────────────────
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	consumer, err := NewConsumer(ConsumerConfig{
		NATSUrl:       cfg.NATSUrl,
		Streams:       cfg.Streams,
		BatchSize:     cfg.BatchSize,
		FlushInterval: cfg.FlushInterval,
		Filter:        filter,
		RetryPolicy: RetryPolicy{
			MaxRetries:  cfg.MaxRetries,
			BaseBackoff: cfg.RetryBaseBackoff,
			MaxBackoff:  cfg.RetryMaxBackoff,
			Jitter:      true,
		},
		SinkName:        cfg.SIEMType,
		CBFailThreshold: cfg.CBFailThreshold,
		CBSuccThreshold: cfg.CBSuccThreshold,
		CBOpenTimeout:   cfg.CBOpenTimeout,
		DLQSubject:      cfg.DLQSubject,
	}, fmtr, sink, logger)
	if err != nil {
		logger.Error("failed to create consumer", "error", err)
		os.Exit(1)
	}
	defer consumer.Close()

	// ── Signal handling ───────────────────────────────
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		errCh <- consumer.Run(ctx)
	}()

	select {
	case sig := <-sigCh:
		logger.Info("received signal, shutting down", "signal", sig)
		cancel()
		// Give consumers time to finish in-flight batches
		<-time.After(5 * time.Second)
	case err := <-errCh:
		if err != nil {
			logger.Error("consumer exited with error", "error", err)
			os.Exit(1)
		}
	}

	logger.Info("siem-forwarder stopped")
}

// ── Config loading ────────────────────────────────────

func loadConfig() Config {
	cfg := Config{
		NATSUrl:         envOr("NATS_URL", "nats://nats:4222"),
		Format:          envOr("OUTPUT_FORMAT", "json"),
		SIEMType:        envOr("SIEM_TYPE", "syslog"),
		SyslogEndpoint:  envOr("SYSLOG_ENDPOINT", "localhost:514"),
		SyslogProtocol:  envOr("SYSLOG_PROTOCOL", "tcp"),
		SyslogFacility:  envOr("SYSLOG_FACILITY", "local0"),
		SplunkEndpoint:  envOr("SPLUNK_ENDPOINT", ""),
		SplunkToken:     envOr("SPLUNK_HEC_TOKEN", ""),
		SplunkIndex:     envOr("SPLUNK_INDEX", "cicdecoy"),
		SplunkSource:    envOr("SPLUNK_SOURCE", "cicdecoy-forwarder"),
		ElasticEndpoint:       envOr("ELASTIC_ENDPOINT", ""),
		ElasticIndex:          envOr("ELASTIC_INDEX", "cicdecoy-raw"),
		ElasticUsername:       envOr("ELASTIC_USERNAME", ""),
		ElasticPassword:       envOr("ELASTIC_PASSWORD", ""),
		ElasticAPIKey:         envOr("ELASTIC_API_KEY", ""),
		ElasticDataStream:     envOr("SIEM_ELASTIC_DATA_STREAM", "false") == "true",
		ElasticDataStreamName: envOr("SIEM_ELASTIC_DATA_STREAM_NAME", "logs-cicdecoy-default"),
		ElasticILMPolicy:      envOr("SIEM_ELASTIC_ILM_POLICY", "cicdecoy-ilm"),
		ElasticSetupILM:       envOr("SIEM_ELASTIC_SETUP_ILM", "false") == "true",
		WebhookURL:          envOr("WEBHOOK_URL", ""),
		SentinelWorkspaceID: envOr("SIEM_SENTINEL_WORKSPACE_ID", ""),
		SentinelSharedKey:   envOr("SIEM_SENTINEL_SHARED_KEY", ""),
		SentinelLogType:     envOr("SIEM_SENTINEL_LOG_TYPE", "CICDecoy"),
		DatadogAPIKey:       envOr("SIEM_DATADOG_API_KEY", ""),
		DatadogSite:         envOr("SIEM_DATADOG_SITE", "us1"),
		DatadogSource:       envOr("SIEM_DATADOG_SOURCE", "cicdecoy"),
		DatadogService:      envOr("SIEM_DATADOG_SERVICE", "cicdecoy"),
		DatadogTags:         envOr("SIEM_DATADOG_TAGS", "env:production"),
		TLSSkipVerify:   envOr("TLS_SKIP_VERIFY", "false") == "true",
		BatchSize:        envInt("BATCH_SIZE", 100),
		FlushInterval:    envDuration("FLUSH_INTERVAL", 5*time.Second),
		LogLevel:         envOr("LOG_LEVEL", "info"),
		MaxRetries:       envInt("MAX_RETRIES", 3),
		RetryBaseBackoff: envDuration("RETRY_BASE_BACKOFF", 1*time.Second),
		RetryMaxBackoff:  envDuration("RETRY_MAX_BACKOFF", 30*time.Second),
		CBFailThreshold:  envInt("CB_FAILURE_THRESHOLD", 5),
		CBSuccThreshold:  envInt("CB_SUCCESS_THRESHOLD", 2),
		CBOpenTimeout:    envDuration("CB_OPEN_TIMEOUT", 30*time.Second),
		DLQSubject:       envOr("DLQ_SUBJECT", "cicdecoy.siem.dlq"),
	}

	// Parse webhook headers: "Key1:Value1,Key2:Value2"
	if h := os.Getenv("WEBHOOK_HEADERS"); h != "" {
		cfg.WebhookHeaders = make(map[string]string)
		for _, pair := range strings.Split(h, ",") {
			parts := strings.SplitN(pair, ":", 2)
			if len(parts) != 2 {
				continue
			}
			key := strings.TrimSpace(parts[0])
			value := strings.TrimSpace(parts[1])
			if strings.ContainsAny(key, "\r\n") || strings.ContainsAny(value, "\r\n") {
				slog.Warn("skipping webhook header with newline characters", "key", key)
				continue
			}
			cfg.WebhookHeaders[key] = value
		}
	}

	// Parse streams: "DECOY_EVENTS:siem-forwarder,ALERTS:siem-alert-forwarder"
	streamStr := envOr("STREAMS", "DECOY_EVENTS:siem-forwarder,ALERTS:siem-alert-forwarder,FALCO_ALERTS:siem-falco-forwarder")
	for _, s := range strings.Split(streamStr, ",") {
		parts := strings.SplitN(strings.TrimSpace(s), ":", 2)
		if len(parts) == 2 {
			cfg.Streams = append(cfg.Streams, StreamConfig{
				Stream:   parts[0],
				Consumer: parts[1],
			})
		}
	}

	return cfg
}

// ── Helpers ───────────────────────────────────────────

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	var i int
	if _, err := fmt.Sscanf(v, "%d", &i); err != nil {
		slog.Warn("invalid integer env var, using default", "key", key, "value", v, "default", fallback)
		return fallback
	}
	if i <= 0 {
		return fallback
	}
	return i
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}

// splitCSV splits a comma-separated string into trimmed, non-empty tokens.
func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func parseLogLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
