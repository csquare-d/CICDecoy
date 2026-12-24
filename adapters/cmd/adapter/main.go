// CI/CDecoy Adapter Runner
//
// Wires together: adapter → channel → NATS publisher
//
// Usage:
//   cicdecoy-adapter --adapter cowrie --decoy-name bastion-dmz-01 --decoy-tier 3
//   cicdecoy-adapter --adapter dionaea --decoy-name smb-fileshare-02
//   cicdecoy-adapter --adapter tpot --decoy-name tpot-external-01  (reserved — not yet implemented)
//
// The adapter reads from its honeypot source, translates to the CI/CDecoy
// common event schema, and publishes to NATS. That's the entire job.
// Enrichment, ATT&CK mapping, correlation, storage — all downstream.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/cicdecoy/adapters/adapters/adbhoney"
	"github.com/cicdecoy/adapters/adapters/conpot"
	"github.com/cicdecoy/adapters/adapters/cowrie"
	"github.com/cicdecoy/adapters/adapters/dionaea"
	"github.com/cicdecoy/adapters/adapters/dnshoney"
	"github.com/cicdecoy/adapters/adapters/elasticpot"
	"github.com/cicdecoy/adapters/adapters/endlessh"
	"github.com/cicdecoy/adapters/adapters/galah"
	"github.com/cicdecoy/adapters/adapters/glutton"
	"github.com/cicdecoy/adapters/adapters/hellpot"
	"github.com/cicdecoy/adapters/adapters/heralding"
	"github.com/cicdecoy/adapters/adapters/honeydb"
	"github.com/cicdecoy/adapters/adapters/honeything"
	"github.com/cicdecoy/adapters/adapters/log4pot"
	"github.com/cicdecoy/adapters/adapters/mailoney"
	"github.com/cicdecoy/adapters/adapters/miniprint"
	"github.com/cicdecoy/adapters/adapters/mqtthoney"
	"github.com/cicdecoy/adapters/adapters/nosqlpot"
	"github.com/cicdecoy/adapters/adapters/npmtrap"
	"github.com/cicdecoy/adapters/adapters/opencanary"
	"github.com/cicdecoy/adapters/adapters/pypitrap"
	"github.com/cicdecoy/adapters/adapters/pyrdp"
	"github.com/cicdecoy/adapters/adapters/qhoneypots"
	"github.com/cicdecoy/adapters/adapters/rdpy"
	"github.com/cicdecoy/adapters/adapters/registrytrap"
	"github.com/cicdecoy/adapters/adapters/sentrypeer"
	"github.com/cicdecoy/adapters/adapters/tanner"
	"github.com/cicdecoy/adapters/adapters/tpot"
	"github.com/cicdecoy/adapters/adapters/whaler"
	"github.com/cicdecoy/adapters/adapters/wordpot"
	"github.com/cicdecoy/adapters/pkg/adapter"
	"github.com/cicdecoy/adapters/pkg/nats"
	"github.com/cicdecoy/adapters/pkg/schema"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	// ── Config from env vars ──────────────────────────
	adapterName := envOr("ADAPTER_TYPE", "cowrie")
	commonCfg := adapter.Config{
		DecoyName:     envOr("ADAPTER_DECOY_NAME", adapterName+"-default"),
		DecoyTier:     envInt("ADAPTER_DECOY_TIER", 1),
		SessionPrefix: envOr("ADAPTER_SESSION_PREFIX", adapterName),
	}

	natsCfg := nats.Config{
		NATSUrl: envOr("NATS_URL", "nats://nats.cicdecoy.svc.cluster.local:4222"),
		Stream:  envOr("NATS_STREAM", "DECOY_EVENTS"),
	}

	// ── Build the adapter ─────────────────────────────
	var a adapter.Adapter

	switch adapterName {
	case "cowrie":
		a = cowrie.New(cowrie.Config{
			LogPath: envOr("COWRIE_LOG_PATH", "/var/log/cowrie/cowrie.json"),
		}, commonCfg, logger)

	case "dionaea":
		a = dionaea.New(dionaea.Config{
			LogPath: envOr("DIONAEA_LOG_PATH", "/var/lib/dionaea/dionaea.json"),
		}, commonCfg, logger)

	case "conpot":
		a = conpot.New(conpot.Config{
			LogPath:        envOr("CONPOT_LOG_PATH", "/var/log/conpot/conpot.log"),
			CheckpointPath: envOr("CONPOT_CHECKPOINT_PATH", ""),
			Backfill:       envOr("CONPOT_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "opencanary":
		a = opencanary.New(opencanary.Config{
			LogPath:        envOr("OPENCANARY_LOG_PATH", "/var/log/opencanary/opencanary.log"),
			CheckpointPath: envOr("OPENCANARY_CHECKPOINT_PATH", ""),
			Backfill:       envOr("OPENCANARY_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "heralding":
		a = heralding.New(heralding.Config{
			LogPath:        envOr("HERALDING_LOG_PATH", "/var/log/heralding/log_auth.json"),
			CheckpointPath: envOr("HERALDING_CHECKPOINT_PATH", ""),
			Backfill:       envOr("HERALDING_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "endlessh":
		a = endlessh.New(endlessh.Config{
			LogPath:        envOr("ENDLESSH_LOG_PATH", "/var/log/endlessh/endlessh.json"),
			CheckpointPath: envOr("ENDLESSH_CHECKPOINT_PATH", ""),
			Backfill:       envOr("ENDLESSH_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "tanner":
		a = tanner.New(tanner.Config{
			LogPath:        envOr("TANNER_LOG_PATH", "/var/log/tanner/tanner.json"),
			CheckpointPath: envOr("TANNER_CHECKPOINT_PATH", ""),
			Backfill:       envOr("TANNER_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "rdpy":
		a = rdpy.New(rdpy.Config{
			LogPath:        envOr("RDPY_LOG_PATH", "/var/log/rdpy/rdpy.json"),
			CheckpointPath: envOr("RDPY_CHECKPOINT_PATH", ""),
			Backfill:       envOr("RDPY_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "mailoney":
		a = mailoney.New(mailoney.Config{
			LogPath:        envOr("MAILONEY_LOG_PATH", "/var/log/mailoney/mailoney.log"),
			CheckpointPath: envOr("MAILONEY_CHECKPOINT_PATH", ""),
			Backfill:       envOr("MAILONEY_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "elasticpot":
		a = elasticpot.New(elasticpot.Config{
			LogPath:        envOr("ELASTICPOT_LOG_PATH", "/var/log/elasticpot/elasticpot.json"),
			CheckpointPath: envOr("ELASTICPOT_CHECKPOINT_PATH", ""),
			Backfill:       envOr("ELASTICPOT_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "sentrypeer":
		a = sentrypeer.New(sentrypeer.Config{
			LogPath:        envOr("SENTRYPEER_LOG_PATH", "/var/log/sentrypeer/sentrypeer.json"),
			CheckpointPath: envOr("SENTRYPEER_CHECKPOINT_PATH", ""),
			Backfill:       envOr("SENTRYPEER_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "glutton":
		a = glutton.New(glutton.Config{
			LogPath:        envOr("GLUTTON_LOG_PATH", "/var/log/glutton/glutton.json"),
			CheckpointPath: envOr("GLUTTON_CHECKPOINT_PATH", ""),
			Backfill:       envOr("GLUTTON_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "honeydb":
		a = honeydb.New(honeydb.Config{
			LogPath:        envOr("HONEYDB_LOG_PATH", "/var/log/honeydb/honeydb.json"),
			CheckpointPath: envOr("HONEYDB_CHECKPOINT_PATH", ""),
			Backfill:       envOr("HONEYDB_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "adbhoney":
		a = adbhoney.New(adbhoney.Config{
			LogPath:        envOr("ADBHONEY_LOG_PATH", "/var/log/adbhoney/adbhoney.json"),
			CheckpointPath: envOr("ADBHONEY_CHECKPOINT_PATH", ""),
			Backfill:       envOr("ADBHONEY_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "wordpot":
		a = wordpot.New(wordpot.Config{
			LogPath:        envOr("WORDPOT_LOG_PATH", "/var/log/wordpot/wordpot.json"),
			CheckpointPath: envOr("WORDPOT_CHECKPOINT_PATH", ""),
			Backfill:       envOr("WORDPOT_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "miniprint":
		a = miniprint.New(miniprint.Config{
			LogPath:        envOr("MINIPRINT_LOG_PATH", "/var/log/miniprint/miniprint.json"),
			CheckpointPath: envOr("MINIPRINT_CHECKPOINT_PATH", ""),
			Backfill:       envOr("MINIPRINT_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "log4pot":
		a = log4pot.New(log4pot.Config{
			LogPath:        envOr("LOG4POT_LOG_PATH", "/var/log/log4pot/log4pot.json"),
			CheckpointPath: envOr("LOG4POT_CHECKPOINT_PATH", ""),
			Backfill:       envOr("LOG4POT_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "hellpot":
		a = hellpot.New(hellpot.Config{
			LogPath:        envOr("HELLPOT_LOG_PATH", "/var/log/hellpot/hellpot.json"),
			CheckpointPath: envOr("HELLPOT_CHECKPOINT_PATH", ""),
			Backfill:       envOr("HELLPOT_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "whaler":
		a = whaler.New(whaler.Config{
			LogPath:        envOr("WHALER_LOG_PATH", "/var/log/whaler/whaler.json"),
			CheckpointPath: envOr("WHALER_CHECKPOINT_PATH", ""),
			Backfill:       envOr("WHALER_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "galah":
		a = galah.New(galah.Config{
			LogPath:        envOr("GALAH_LOG_PATH", "/var/log/galah/galah.json"),
			CheckpointPath: envOr("GALAH_CHECKPOINT_PATH", ""),
			Backfill:       envOr("GALAH_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "nosqlpot":
		a = nosqlpot.New(nosqlpot.Config{
			LogPath:        envOr("NOSQLPOT_LOG_PATH", "/var/log/nosqlpot/nosqlpot.json"),
			CheckpointPath: envOr("NOSQLPOT_CHECKPOINT_PATH", ""),
			Backfill:       envOr("NOSQLPOT_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "qhoneypots":
		a = qhoneypots.New(qhoneypots.Config{
			LogPath:        envOr("QHONEYPOTS_LOG_PATH", "/var/log/qhoneypots/qhoneypots.json"),
			CheckpointPath: envOr("QHONEYPOTS_CHECKPOINT_PATH", ""),
			Backfill:       envOr("QHONEYPOTS_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "dnshoney":
		a = dnshoney.New(dnshoney.Config{
			LogPath:        envOr("DNSHONEY_LOG_PATH", "/var/log/dnshoney/dnshoney.json"),
			CheckpointPath: envOr("DNSHONEY_CHECKPOINT_PATH", ""),
			Backfill:       envOr("DNSHONEY_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "honeything":
		a = honeything.New(honeything.Config{
			LogPath:        envOr("HONEYTHING_LOG_PATH", "/var/log/honeything/honeything.json"),
			CheckpointPath: envOr("HONEYTHING_CHECKPOINT_PATH", ""),
			Backfill:       envOr("HONEYTHING_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "mqtthoney":
		a = mqtthoney.New(mqtthoney.Config{
			LogPath:        envOr("MQTTHONEY_LOG_PATH", "/var/log/mqtthoney/mqtthoney.json"),
			CheckpointPath: envOr("MQTTHONEY_CHECKPOINT_PATH", ""),
			Backfill:       envOr("MQTTHONEY_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "pyrdp":
		a = pyrdp.New(pyrdp.Config{
			LogPath:        envOr("PYRDP_LOG_PATH", "/var/log/pyrdp/pyrdp.json"),
			CheckpointPath: envOr("PYRDP_CHECKPOINT_PATH", ""),
			Backfill:       envOr("PYRDP_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "npmtrap":
		a = npmtrap.New(npmtrap.Config{
			LogPath:        envOr("NPMTRAP_LOG_PATH", "/var/log/npmtrap/npmtrap.json"),
			CheckpointPath: envOr("NPMTRAP_CHECKPOINT_PATH", ""),
			Backfill:       envOr("NPMTRAP_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "pypitrap":
		a = pypitrap.New(pypitrap.Config{
			LogPath:        envOr("PYPITRAP_LOG_PATH", "/var/log/pypitrap/pypitrap.json"),
			CheckpointPath: envOr("PYPITRAP_CHECKPOINT_PATH", ""),
			Backfill:       envOr("PYPITRAP_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "registrytrap":
		a = registrytrap.New(registrytrap.Config{
			LogPath:        envOr("REGISTRYTRAP_LOG_PATH", "/var/log/registrytrap/registrytrap.json"),
			CheckpointPath: envOr("REGISTRYTRAP_CHECKPOINT_PATH", ""),
			Backfill:       envOr("REGISTRYTRAP_BACKFILL", "") == "true",
		}, commonCfg, logger)

	case "tpot":
		a = tpot.New(tpot.Config{
			ElasticsearchURL: envOr("TPOT_ES_URL", "http://localhost:64298"),
			IndexPattern:     envOr("TPOT_INDEX_PATTERN", "logstash-*"),
		}, commonCfg, logger)

	default:
		logger.Error("unknown adapter type", "adapter", adapterName)
		os.Exit(1)
	}

	// ── Wire it up ────────────────────────────────────
	//
	//   [Honeypot] → [Adapter] → chan Event → [Publisher] → [NATS]
	//                                                          ↓
	//                                              cicdecoy.decoy.events.{decoy}.{type}
	//                                                          ↓
	//                                              [Enrichment Pipeline]
	//                                                          ↓
	//                                              [TimescaleDB / STIX / SIEM]

	pub, err := nats.New(natsCfg, logger)
	if err != nil {
		logger.Error("failed to create publisher", "error", err)
		os.Exit(1)
	}
	defer pub.Close()

	events := make(chan schema.Event, 1000)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		logger.Info("received signal, shutting down", "signal", sig)
		cancel()
	}()

	// Health check
	if err := a.HealthCheck(ctx); err != nil {
		logger.Error("adapter health check failed",
			"adapter", a.Name(),
			"error", err,
		)
		os.Exit(1)
	}

	logger.Info("starting adapter",
		"adapter", a.Name(),
		"decoy_name", commonCfg.DecoyName,
		"decoy_tier", commonCfg.DecoyTier,
		"nats_url", natsCfg.NATSUrl,
	)

	// Start publisher (consumes from channel, publishes to NATS)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := pub.Run(ctx, events); err != nil && ctx.Err() == nil {
			logger.Error("publisher error", "error", err)
		}
	}()

	// Start adapter (reads from honeypot, produces to channel)
	if err := a.Start(ctx, events); err != nil && ctx.Err() == nil {
		logger.Error("adapter error", "error", err, "adapter", a.Name())
	}

	// Adapter has stopped producing; close the channel so the publisher
	// drains remaining events instead of blocking forever.
	close(events)

	// Wait for the publisher to finish draining buffered events.
	wg.Wait()

	logger.Info("adapter shutdown complete", "adapter", a.Name())
}

// ── Env helpers ───────────────────────────────────────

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
	var n int
	fmt.Sscanf(v, "%d", &n)
	if n == 0 {
		return fallback
	}
	return n
}
