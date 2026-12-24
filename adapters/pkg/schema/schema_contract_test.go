package schema

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// validEventTypes is the canonical set from the adapter contract spec.
var validEventTypes = map[string]bool{
	"connection":           true,
	"auth.attempt":         true,
	"auth.success":         true,
	"auth.failure":         true,
	"command.exec":         true,
	"file.access":          true,
	"alert":                true,
	"honeytoken.triggered": true,
	"session.closed":       true,
}

// validSeverities from the adapter contract spec.
var validSeverities = map[string]bool{
	"info": true, "low": true, "medium": true, "high": true, "critical": true,
}

// contractEvent builds an event that simulates adapter output for a given
// adapter name, event type, and severity.
func contractEvent(adapterName, decoy string, tier int, eventType, severity string) Event {
	ev := NewEvent(adapterName, decoy, tier)
	ev.SessionID = adapterName + "-test-session-01"
	ev.EventType = eventType
	ev.Severity = severity
	ev.SourceIP = "10.0.0.1"
	ev.SourcePort = 12345
	ev.Data = map[string]any{
		"test_key": "test_value",
	}
	ev.Adapter.OriginalEventID = "original-123"
	return ev
}

// adapterEventSpecs describes representative events from each adapter.
// These cover all event types each adapter can produce.
var adapterEventSpecs = []struct {
	name        string
	adapterName string
	decoy       string
	tier        int
	eventType   string
	severity    string
}{
	// Cowrie events
	{"cowrie_connection", "cowrie", "bastion-dmz-01", 3, "connection", "info"},
	{"cowrie_auth_success", "cowrie", "bastion-dmz-01", 3, "auth.attempt", "medium"},
	{"cowrie_auth_failure", "cowrie", "bastion-dmz-01", 3, "auth.attempt", "info"},
	{"cowrie_command_exec", "cowrie", "bastion-dmz-01", 3, "command.exec", "medium"},
	{"cowrie_command_high", "cowrie", "bastion-dmz-01", 3, "command.exec", "high"},
	{"cowrie_file_access", "cowrie", "bastion-dmz-01", 3, "file.access", "high"},
	{"cowrie_session_closed", "cowrie", "bastion-dmz-01", 3, "session.closed", "info"},

	// Dionaea events
	{"dionaea_connection", "dionaea", "smb-fileshare-02", 2, "connection", "info"},
	{"dionaea_auth", "dionaea", "smb-fileshare-02", 2, "auth.attempt", "medium"},
	{"dionaea_download", "dionaea", "smb-fileshare-02", 2, "file.access", "high"},

	// T-Pot events
	{"tpot_connection", "tpot", "tpot-external-01", 4, "connection", "info"},
	{"tpot_auth", "tpot", "tpot-external-01", 4, "auth.attempt", "medium"},
	{"tpot_command", "tpot", "tpot-external-01", 4, "command.exec", "medium"},
	{"tpot_file", "tpot", "tpot-external-01", 4, "file.access", "high"},
}

// TestSchemaContract_AllAdapters validates that events from all adapters
// conform to the CI/CDecoy adapter contract specification.
func TestSchemaContract_AllAdapters(t *testing.T) {
	for _, spec := range adapterEventSpecs {
		t.Run(spec.name, func(t *testing.T) {
			ev := contractEvent(spec.adapterName, spec.decoy, spec.tier, spec.eventType, spec.severity)
			validateContract(t, ev, spec.adapterName)
		})
	}
}

// validateContract checks all required contract invariants on a single event.
func validateContract(t *testing.T, ev Event, expectedAdapter string) {
	t.Helper()

	// EventID must be a valid UUID
	if !uuidRE.MatchString(ev.EventID) {
		t.Errorf("EventID %q is not a valid UUID", ev.EventID)
	}

	// Timestamp must not be zero
	if ev.Timestamp.IsZero() {
		t.Error("Timestamp is zero")
	}

	// Version must be "1.0"
	if ev.Version != "1.0" {
		t.Errorf("Version = %q, want %q", ev.Version, "1.0")
	}

	// Source.Decoy must not be empty
	if ev.Source.Decoy == "" {
		t.Error("Source.Decoy is empty")
	}

	// Source.Tier must be 1-5
	if ev.Source.Tier < 1 || ev.Source.Tier > 5 {
		t.Errorf("Source.Tier = %d, want 1-5", ev.Source.Tier)
	}

	// SessionID must not be empty and must start with adapter prefix
	if ev.SessionID == "" {
		t.Error("SessionID is empty")
	}
	if !strings.HasPrefix(ev.SessionID, expectedAdapter+"-") {
		t.Errorf("SessionID %q does not start with %q", ev.SessionID, expectedAdapter+"-")
	}

	// EventType must be one of the canonical types
	if !validEventTypes[ev.EventType] {
		t.Errorf("EventType %q is not a valid canonical event type", ev.EventType)
	}

	// Severity must be one of the valid values
	if !validSeverities[ev.Severity] {
		t.Errorf("Severity %q is not a valid severity", ev.Severity)
	}

	// Data must not be nil
	if ev.Data == nil {
		t.Error("Data is nil")
	}

	// Adapter.Name must match
	if ev.Adapter.Name != expectedAdapter {
		t.Errorf("Adapter.Name = %q, want %q", ev.Adapter.Name, expectedAdapter)
	}

	// Must serialize to valid JSON
	data, err := ev.JSON()
	if err != nil {
		t.Fatalf("JSON() error: %v", err)
	}

	// Must be valid JSON
	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("JSON output is not valid: %v", err)
	}

	// event_id must be present in serialized form
	if _, ok := parsed["event_id"]; !ok {
		t.Error("serialized JSON missing event_id")
	}
	// version must be present
	if _, ok := parsed["version"]; !ok {
		t.Error("serialized JSON missing version")
	}
	// source must be present
	if _, ok := parsed["source"]; !ok {
		t.Error("serialized JSON missing source")
	}
	// data must be present
	if _, ok := parsed["data"]; !ok {
		t.Error("serialized JSON missing data")
	}
}

// TestSchemaContract_UniqueEventIDs verifies that every event gets a
// unique EventID, even when created in rapid succession.
func TestSchemaContract_UniqueEventIDs(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 100; i++ {
		ev := NewEvent("test", "decoy", 1)
		if seen[ev.EventID] {
			t.Fatalf("duplicate EventID %q at iteration %d", ev.EventID, i)
		}
		seen[ev.EventID] = true
	}
}

// TestSchemaContract_NATSSubjectFormat verifies that NATS subjects follow
// the expected pattern for all event types.
func TestSchemaContract_NATSSubjectFormat(t *testing.T) {
	for _, spec := range adapterEventSpecs {
		t.Run(spec.name, func(t *testing.T) {
			ev := contractEvent(spec.adapterName, spec.decoy, spec.tier, spec.eventType, spec.severity)
			subject := ev.NATSSubject()

			if !strings.HasPrefix(subject, "cicdecoy.decoy.events.") {
				t.Errorf("subject %q does not start with expected prefix", subject)
			}

			// Subject must contain the decoy name
			if !strings.Contains(subject, spec.decoy) {
				t.Errorf("subject %q does not contain decoy name %q", subject, spec.decoy)
			}
		})
	}
}

// TestSchemaContract_ComputeHash verifies that content hash can be computed
// and is deterministic.
func TestSchemaContract_ComputeHash(t *testing.T) {
	ev := contractEvent("cowrie", "bastion-01", 3, "auth.attempt", "medium")

	ev.ComputeHash()
	if ev.ContentHash == "" {
		t.Fatal("ComputeHash produced empty hash")
	}

	// Hash should be deterministic -- computing again on the same event
	// (with hash cleared internally) should yield the same result.
	firstHash := ev.ContentHash
	ev.ComputeHash()
	if ev.ContentHash != firstHash {
		t.Errorf("ComputeHash is not deterministic: %q vs %q", ev.ContentHash, firstHash)
	}

	// A different event should produce a different hash.
	ev2 := contractEvent("cowrie", "bastion-01", 3, "command.exec", "high")
	ev2.ComputeHash()
	if ev2.ContentHash == firstHash {
		t.Error("different events produced the same hash")
	}
}

// TestSchemaContract_DefaultSeverity verifies that NewEvent defaults to
// "info" severity as specified in the contract.
func TestSchemaContract_DefaultSeverity(t *testing.T) {
	ev := NewEvent("test", "decoy", 1)
	if ev.Severity != "info" {
		t.Errorf("default Severity = %q, want %q", ev.Severity, "info")
	}
}

// TestSchemaContract_DataInitialized verifies that the Data map is
// initialized (not nil) by NewEvent.
func TestSchemaContract_DataInitialized(t *testing.T) {
	ev := NewEvent("test", "decoy", 1)
	if ev.Data == nil {
		t.Error("Data map should be initialized by NewEvent")
	}
}
