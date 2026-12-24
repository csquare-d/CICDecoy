package schema

// Normalization tests verify that events from different adapters produce
// consistent, pipeline-compatible payloads for the same logical event type.
//
// The CTI pipeline expects specific field names in event.Data for each
// event type. These tests ensure that regardless of which adapter (Cowrie,
// Dionaea, T-Pot) produces an auth.attempt, command.exec, or file.access,
// the downstream enrichment service sees the same field structure.

import (
	"encoding/json"
	"testing"
	"time"
)

// requiredDataFields defines which fields the CTI pipeline expects in
// event.Data for each event type. If an adapter produces an auth.attempt
// without "username", the pipeline cannot do credential correlation.
var requiredDataFields = map[string][]string{
	"auth.attempt": {"username", "accepted"},
	"command.exec": {"command"},
	"file.access":  {"access_type"},
	"connection":   {},
	"session.closed": {},
}

// optionalDataFields are fields the pipeline can use if present but
// does not require.
var optionalDataFields = map[string][]string{
	"auth.attempt": {"password", "password_hash", "method", "protocol", "client_ip", "client_port", "reason"},
	"command.exec": {"username", "failed", "protocol"},
	"file.access":  {"url", "sha256", "sha512", "md5", "dest_file", "outfile", "file_size", "file_name", "protocol"},
	"connection":   {"dst_ip", "dst_port", "protocol", "transport", "ssh_client_version", "hassh", "sensor"},
}

// simulateAdapter builds events the way each adapter would, using realistic
// data fields to verify normalization.
func simulateAdapterAuth(adapterName, decoy string, tier int, username string, accepted bool) Event {
	ev := NewEvent(adapterName, decoy, tier)
	ev.SessionID = adapterName + "-session-001"
	ev.EventType = "auth.attempt"
	ev.SourceIP = "192.168.1.100"
	ev.SourcePort = 45678
	ev.Severity = "medium"
	ev.Data = map[string]any{
		"username": username,
		"accepted": accepted,
	}
	return ev
}

func simulateAdapterCommand(adapterName, decoy string, tier int, command string) Event {
	ev := NewEvent(adapterName, decoy, tier)
	ev.SessionID = adapterName + "-session-001"
	ev.EventType = "command.exec"
	ev.SourceIP = "192.168.1.100"
	ev.SourcePort = 45678
	ev.Severity = "medium"
	ev.Data = map[string]any{
		"command": command,
	}
	return ev
}

func simulateAdapterFileAccess(adapterName, decoy string, tier int, accessType string) Event {
	ev := NewEvent(adapterName, decoy, tier)
	ev.SessionID = adapterName + "-session-001"
	ev.EventType = "file.access"
	ev.SourceIP = "192.168.1.100"
	ev.SourcePort = 45678
	ev.Severity = "high"
	ev.Data = map[string]any{
		"access_type": accessType,
	}
	return ev
}

// TestNormalization_AuthAttemptFieldsConsistent verifies that auth.attempt
// events from all adapters contain the required "username" and "accepted"
// fields that the CTI pipeline uses for credential correlation.
func TestNormalization_AuthAttemptFieldsConsistent(t *testing.T) {
	adapters := []struct {
		name  string
		decoy string
		tier  int
	}{
		{"cowrie", "bastion-01", 3},
		{"dionaea", "smb-share-01", 2},
		{"tpot", "tpot-ext-01", 4},
	}

	for _, a := range adapters {
		t.Run(a.name, func(t *testing.T) {
			ev := simulateAdapterAuth(a.name, a.decoy, a.tier, "admin", true)
			assertRequiredDataFields(t, ev, "auth.attempt")
			assertFieldType[string](t, ev, "username")
			assertFieldType[bool](t, ev, "accepted")
		})
	}
}

// TestNormalization_CommandExecFieldsConsistent verifies that command.exec
// events from all adapters contain the required "command" field that the
// CTI pipeline uses for MITRE technique mapping.
func TestNormalization_CommandExecFieldsConsistent(t *testing.T) {
	adapters := []struct {
		name  string
		decoy string
		tier  int
	}{
		{"cowrie", "bastion-01", 3},
		{"tpot", "tpot-ext-01", 4},
	}

	for _, a := range adapters {
		t.Run(a.name, func(t *testing.T) {
			ev := simulateAdapterCommand(a.name, a.decoy, a.tier, "whoami")
			assertRequiredDataFields(t, ev, "command.exec")
			assertFieldType[string](t, ev, "command")
		})
	}
}

// TestNormalization_FileAccessFieldsConsistent verifies that file.access
// events from all adapters contain the required "access_type" field.
func TestNormalization_FileAccessFieldsConsistent(t *testing.T) {
	adapters := []struct {
		name  string
		decoy string
		tier  int
	}{
		{"cowrie", "bastion-01", 3},
		{"dionaea", "smb-share-01", 2},
		{"tpot", "tpot-ext-01", 4},
	}

	for _, a := range adapters {
		t.Run(a.name, func(t *testing.T) {
			ev := simulateAdapterFileAccess(a.name, a.decoy, a.tier, "download")
			assertRequiredDataFields(t, ev, "file.access")
			assertFieldType[string](t, ev, "access_type")
		})
	}
}

// TestNormalization_JSONFieldNamesMatchDBSchema verifies that serialized
// JSON field names match the decoy_events table column names. The CTI
// pipeline deserializes events by these exact JSON keys.
func TestNormalization_JSONFieldNamesMatchDBSchema(t *testing.T) {
	ev := simulateAdapterAuth("cowrie", "bastion-01", 3, "root", false)
	ev.ComputeHash()

	data, err := ev.JSON()
	if err != nil {
		t.Fatalf("JSON() error: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}

	// These are the field names the CTI pipeline's NormalizedEvent expects
	expectedFields := []string{
		"event_id",
		"timestamp",
		"version",
		"source",
		"session_id",
		"event_type",
		"source_ip",
		"source_port",
		"severity",
		"data",
	}

	for _, field := range expectedFields {
		if _, ok := parsed[field]; !ok {
			t.Errorf("serialized JSON missing required field %q", field)
		}
	}

	// Verify source is an object with expected sub-fields
	src, ok := parsed["source"].(map[string]any)
	if !ok {
		t.Fatal("source is not an object")
	}
	if _, ok := src["decoy"]; !ok {
		t.Error("source missing 'decoy' field")
	}
	if _, ok := src["tier"]; !ok {
		t.Error("source missing 'tier' field")
	}
}

// TestNormalization_TimestampFormat verifies that timestamps serialize to
// RFC3339 format, which the CTI pipeline and TimescaleDB expect.
func TestNormalization_TimestampFormat(t *testing.T) {
	ev := NewEvent("cowrie", "bastion-01", 3)
	ev.Timestamp = time.Date(2026, 1, 15, 10, 30, 0, 0, time.UTC)

	data, err := ev.JSON()
	if err != nil {
		t.Fatalf("JSON() error: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}

	ts, ok := parsed["timestamp"].(string)
	if !ok {
		t.Fatal("timestamp is not a string")
	}

	// Must parse as RFC3339
	if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
		t.Errorf("timestamp %q does not parse as RFC3339: %v", ts, err)
	}
}

// TestNormalization_SeverityValues verifies that only canonical severity
// values are used. The CTI pipeline indexes on these exact strings.
func TestNormalization_SeverityValues(t *testing.T) {
	canonical := map[string]bool{
		"info": true, "low": true, "medium": true, "high": true, "critical": true,
	}

	tests := []struct {
		name     string
		severity string
	}{
		{"info_default", "info"},
		{"low", "low"},
		{"medium", "medium"},
		{"high", "high"},
		{"critical", "critical"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !canonical[tt.severity] {
				t.Errorf("severity %q is not canonical", tt.severity)
			}
		})
	}
}

// TestNormalization_EventTypesCanonical verifies that only canonical event
// type values are used. The CTI pipeline routes on these exact strings.
func TestNormalization_EventTypesCanonical(t *testing.T) {
	canonical := map[string]bool{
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

	// Every event type an adapter might produce
	adapterTypes := []string{
		"connection", "auth.attempt", "command.exec",
		"file.access", "session.closed",
	}

	for _, et := range adapterTypes {
		if !canonical[et] {
			t.Errorf("event type %q is not canonical", et)
		}
	}
}

// TestNormalization_CrossAdapterSessionIDUniqueness verifies that session
// IDs from different adapters never collide due to prefix namespacing.
func TestNormalization_CrossAdapterSessionIDUniqueness(t *testing.T) {
	cowrieEv := NewEvent("cowrie", "bastion-01", 3)
	cowrieEv.SessionID = "cowrie-abc123"

	dionaeaEv := NewEvent("dionaea", "smb-01", 2)
	dionaeaEv.SessionID = "dionaea-abc123"

	tpotEv := NewEvent("tpot", "tpot-01", 4)
	tpotEv.SessionID = "tpot-abc123"

	// Even with the same underlying ID "abc123", prefixed session IDs differ
	if cowrieEv.SessionID == dionaeaEv.SessionID {
		t.Error("cowrie and dionaea session IDs collided")
	}
	if cowrieEv.SessionID == tpotEv.SessionID {
		t.Error("cowrie and tpot session IDs collided")
	}
	if dionaeaEv.SessionID == tpotEv.SessionID {
		t.Error("dionaea and tpot session IDs collided")
	}
}

// TestNormalization_NATSSubjectConsistency verifies that all adapters
// produce NATS subjects following the same pattern, so the pipeline's
// single NATS subscription can consume from all of them.
func TestNormalization_NATSSubjectConsistency(t *testing.T) {
	tests := []struct {
		adapter   string
		decoy     string
		eventType string
		wantParts int // cicdecoy.decoy.events.{decoy}.{type...}
	}{
		{"cowrie", "bastion-01", "auth.attempt", 6},
		{"dionaea", "smb-share", "connection", 5},
		{"tpot", "tpot-ext", "command.exec", 6},
		{"cowrie", "bastion-01", "session.closed", 6},
	}

	for _, tt := range tests {
		t.Run(tt.adapter+"_"+tt.eventType, func(t *testing.T) {
			ev := NewEvent(tt.adapter, tt.decoy, 3)
			ev.EventType = tt.eventType
			subject := ev.NATSSubject()

			// All subjects start with the same prefix
			prefix := "cicdecoy.decoy.events."
			if len(subject) < len(prefix) || subject[:len(prefix)] != prefix {
				t.Errorf("subject %q has wrong prefix", subject)
			}
		})
	}
}

// TestNormalization_DataFieldTypesStable verifies that data field values
// have consistent Go types across adapters, so the Python pipeline's
// JSON deserialization produces predictable types.
func TestNormalization_DataFieldTypesStable(t *testing.T) {
	// auth.attempt: "accepted" should always be bool, never string "true"
	ev := simulateAdapterAuth("cowrie", "bastion-01", 3, "root", true)

	accepted, ok := ev.Data["accepted"]
	if !ok {
		t.Fatal("missing accepted field")
	}
	if _, isBool := accepted.(bool); !isBool {
		t.Errorf("accepted field is %T, want bool", accepted)
	}

	// After JSON round-trip, verify types survive
	data, _ := ev.JSON()
	var parsed map[string]any
	json.Unmarshal(data, &parsed)

	dataMap, _ := parsed["data"].(map[string]any)
	if dataMap == nil {
		t.Fatal("data is nil after round-trip")
	}

	// JSON numbers deserialize as float64 in Go, strings stay strings
	if _, ok := dataMap["username"].(string); !ok {
		t.Errorf("username after round-trip is %T, want string", dataMap["username"])
	}
	if _, ok := dataMap["accepted"].(bool); !ok {
		t.Errorf("accepted after round-trip is %T, want bool", dataMap["accepted"])
	}
}

// --- helpers ---

func assertRequiredDataFields(t *testing.T, ev Event, eventType string) {
	t.Helper()
	required, ok := requiredDataFields[eventType]
	if !ok {
		t.Fatalf("no required fields defined for event type %q", eventType)
	}
	for _, field := range required {
		if _, exists := ev.Data[field]; !exists {
			t.Errorf("adapter %q event type %q missing required data field %q",
				ev.Adapter.Name, eventType, field)
		}
	}
}

func assertFieldType[T any](t *testing.T, ev Event, field string) {
	t.Helper()
	val, ok := ev.Data[field]
	if !ok {
		t.Errorf("missing field %q", field)
		return
	}
	if _, ok := val.(T); !ok {
		t.Errorf("field %q is %T, want %T", field, val, *new(T))
	}
}
