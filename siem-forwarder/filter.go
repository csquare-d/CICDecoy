package main

import (
	"path/filepath"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// severityRank maps severity labels to numeric ranks for comparison.
var severityRank = map[string]int{
	"info":     0,
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

var eventsFilteredTotal = promauto.NewCounter(prometheus.CounterOpts{
	Name: "siem_events_filtered_total",
	Help: "Total number of events filtered (dropped) before SIEM forwarding.",
})

// EventFilter decides whether an event should be forwarded to the SIEM.
// All checks must pass (AND logic). An empty/zero-value filter allows everything.
type EventFilter struct {
	MinSeverity   string   // "info", "low", "medium", "high", "critical"
	IncludeTypes  []string // glob patterns for event types to include (empty = all)
	ExcludeTypes  []string // glob patterns for event types to exclude
	IncludeDecoys []string // glob patterns for decoy names to include (empty = all)
	ExcludeDecoys []string // glob patterns for decoy names to exclude

	minRank int // cached numeric rank for MinSeverity
}

// FilterConfig holds the raw configuration for building an EventFilter.
type FilterConfig struct {
	MinSeverity   string
	IncludeTypes  []string
	ExcludeTypes  []string
	IncludeDecoys []string
	ExcludeDecoys []string
}

// NewEventFilter creates an EventFilter from the given configuration.
func NewEventFilter(config FilterConfig) *EventFilter {
	f := &EventFilter{
		MinSeverity:   strings.ToLower(config.MinSeverity),
		IncludeTypes:  config.IncludeTypes,
		ExcludeTypes:  config.ExcludeTypes,
		IncludeDecoys: config.IncludeDecoys,
		ExcludeDecoys: config.ExcludeDecoys,
	}
	if f.MinSeverity == "" {
		f.MinSeverity = "info"
	}
	f.minRank = severityRank[f.MinSeverity] // defaults to 0 if unrecognized
	return f
}

// Allow returns true if the event should be forwarded. It checks severity,
// event type, and decoy name filters in order. If any check rejects the
// event, Allow returns false and increments the filtered counter.
func (f *EventFilter) Allow(event map[string]interface{}) bool {
	if f == nil {
		return true
	}

	// ── Severity check ──────────────────────────────
	if f.minRank > 0 {
		sev := strings.ToLower(getStringField(event, "severity"))
		rank, ok := severityRank[sev]
		if !ok {
			// Unknown or missing severity — treat as info (rank 0).
			rank = 0
		}
		if rank < f.minRank {
			eventsFilteredTotal.Inc()
			return false
		}
	}

	// ── Event type check ────────────────────────────
	eventType := getStringField(event, "event_type")
	if !matchGlobs(eventType, f.IncludeTypes, f.ExcludeTypes) {
		eventsFilteredTotal.Inc()
		return false
	}

	// ── Decoy name check ────────────────────────────
	decoyName := getStringField(event, "decoy_name")
	if !matchGlobs(decoyName, f.IncludeDecoys, f.ExcludeDecoys) {
		eventsFilteredTotal.Inc()
		return false
	}

	return true
}

// matchGlobs checks a value against include and exclude glob lists.
// - If include is non-empty, the value must match at least one pattern.
// - If exclude is non-empty, the value must not match any pattern.
// An empty value is matched literally (so "*" would match it).
func matchGlobs(value string, include, exclude []string) bool {
	// Include check: must match at least one pattern.
	if len(include) > 0 {
		matched := false
		for _, pattern := range include {
			if ok, _ := filepath.Match(pattern, value); ok {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	// Exclude check: must not match any pattern.
	for _, pattern := range exclude {
		if ok, _ := filepath.Match(pattern, value); ok {
			return false
		}
	}

	return true
}

// getStringField extracts a string field from the event map.
func getStringField(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}
