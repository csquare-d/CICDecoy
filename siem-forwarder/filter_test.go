package main

import (
	"testing"
)

func makeEvent(severity, eventType, decoyName string) map[string]interface{} {
	e := map[string]interface{}{}
	if severity != "" {
		e["severity"] = severity
	}
	if eventType != "" {
		e["event_type"] = eventType
	}
	if decoyName != "" {
		e["decoy_name"] = decoyName
	}
	return e
}

func TestEmptyFilterAllowsAll(t *testing.T) {
	f := NewEventFilter(FilterConfig{})
	events := []map[string]interface{}{
		makeEvent("info", "command.exec", "bastion-01"),
		makeEvent("critical", "auth.attempt", "web-02"),
		makeEvent("", "", ""),
		{},
	}
	for i, ev := range events {
		if !f.Allow(ev) {
			t.Errorf("event %d: empty filter should allow all events", i)
		}
	}
}

func TestNilFilterAllowsAll(t *testing.T) {
	var f *EventFilter
	if !f.Allow(makeEvent("info", "command.exec", "bastion-01")) {
		t.Error("nil filter should allow all events")
	}
}

func TestSeverityFiltering(t *testing.T) {
	tests := []struct {
		name        string
		minSeverity string
		eventSev    string
		want        bool
	}{
		{"info allows info", "info", "info", true},
		{"info allows critical", "info", "critical", true},
		{"medium rejects info", "medium", "info", false},
		{"medium rejects low", "medium", "low", false},
		{"medium allows medium", "medium", "medium", true},
		{"medium allows high", "medium", "high", true},
		{"medium allows critical", "medium", "critical", true},
		{"critical rejects high", "critical", "high", false},
		{"critical allows critical", "critical", "critical", true},
		{"high rejects missing severity", "high", "", false},
		{"high rejects unknown severity", "high", "banana", false},
		{"info allows missing severity", "info", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := NewEventFilter(FilterConfig{MinSeverity: tt.minSeverity})
			ev := makeEvent(tt.eventSev, "command.exec", "decoy-01")
			if got := f.Allow(ev); got != tt.want {
				t.Errorf("Allow() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIncludeTypes(t *testing.T) {
	f := NewEventFilter(FilterConfig{
		IncludeTypes: []string{"command.*", "auth.*"},
	})

	tests := []struct {
		eventType string
		want      bool
	}{
		{"command.exec", true},
		{"command.response", true},
		{"auth.attempt", true},
		{"auth.success", true},
		{"session.start", false},
		{"file.upload", false},
	}

	for _, tt := range tests {
		t.Run(tt.eventType, func(t *testing.T) {
			ev := makeEvent("info", tt.eventType, "decoy-01")
			if got := f.Allow(ev); got != tt.want {
				t.Errorf("Allow() = %v, want %v for event_type=%q", got, tt.want, tt.eventType)
			}
		})
	}
}

func TestExcludeTypes(t *testing.T) {
	f := NewEventFilter(FilterConfig{
		ExcludeTypes: []string{"session.heartbeat", "connection.close"},
	})

	tests := []struct {
		eventType string
		want      bool
	}{
		{"session.heartbeat", false},
		{"connection.close", false},
		{"command.exec", true},
		{"auth.attempt", true},
	}

	for _, tt := range tests {
		t.Run(tt.eventType, func(t *testing.T) {
			ev := makeEvent("info", tt.eventType, "decoy-01")
			if got := f.Allow(ev); got != tt.want {
				t.Errorf("Allow() = %v, want %v for event_type=%q", got, tt.want, tt.eventType)
			}
		})
	}
}

func TestIncludeAndExcludeTypes(t *testing.T) {
	f := NewEventFilter(FilterConfig{
		IncludeTypes: []string{"command.*"},
		ExcludeTypes: []string{"command.response"},
	})

	tests := []struct {
		eventType string
		want      bool
	}{
		{"command.exec", true},
		{"command.response", false}, // included but then excluded
		{"auth.attempt", false},     // not in include list
	}

	for _, tt := range tests {
		t.Run(tt.eventType, func(t *testing.T) {
			ev := makeEvent("info", tt.eventType, "decoy-01")
			if got := f.Allow(ev); got != tt.want {
				t.Errorf("Allow() = %v, want %v for event_type=%q", got, tt.want, tt.eventType)
			}
		})
	}
}

func TestIncludeDecoys(t *testing.T) {
	f := NewEventFilter(FilterConfig{
		IncludeDecoys: []string{"bastion-*", "web-*"},
	})

	tests := []struct {
		decoy string
		want  bool
	}{
		{"bastion-01", true},
		{"bastion-dmz-01", false}, // filepath.Match doesn't match across path-like segments; "bastion-*" matches "bastion-" + anything without separator
		{"web-prod-01", false},
		{"db-01", false},
	}

	// Note: filepath.Match("bastion-*", "bastion-dmz-01") returns true
	// because * matches any sequence of non-Separator characters.
	// Since there's no path separator, it matches. Let me fix the expected values.
	tests = []struct {
		decoy string
		want  bool
	}{
		{"bastion-01", true},
		{"bastion-dmz-01", true}, // * matches any non-separator chars
		{"web-prod-01", true},
		{"db-01", false},
	}

	for _, tt := range tests {
		t.Run(tt.decoy, func(t *testing.T) {
			ev := makeEvent("info", "command.exec", tt.decoy)
			if got := f.Allow(ev); got != tt.want {
				t.Errorf("Allow() = %v, want %v for decoy=%q", got, tt.want, tt.decoy)
			}
		})
	}
}

func TestExcludeDecoys(t *testing.T) {
	f := NewEventFilter(FilterConfig{
		ExcludeDecoys: []string{"test-*", "dev-*"},
	})

	tests := []struct {
		decoy string
		want  bool
	}{
		{"test-01", false},
		{"dev-bastion", false},
		{"prod-bastion-01", true},
		{"bastion-01", true},
	}

	for _, tt := range tests {
		t.Run(tt.decoy, func(t *testing.T) {
			ev := makeEvent("info", "command.exec", tt.decoy)
			if got := f.Allow(ev); got != tt.want {
				t.Errorf("Allow() = %v, want %v for decoy=%q", got, tt.want, tt.decoy)
			}
		})
	}
}

func TestCombinedFilters(t *testing.T) {
	f := NewEventFilter(FilterConfig{
		MinSeverity:   "medium",
		IncludeTypes:  []string{"command.*", "auth.*"},
		ExcludeDecoys: []string{"test-*"},
	})

	tests := []struct {
		name string
		sev  string
		typ  string
		dec  string
		want bool
	}{
		{"passes all checks", "high", "command.exec", "prod-01", true},
		{"severity too low", "low", "command.exec", "prod-01", false},
		{"type not included", "high", "session.start", "prod-01", false},
		{"decoy excluded", "high", "command.exec", "test-01", false},
		{"all fail", "info", "session.heartbeat", "test-01", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev := makeEvent(tt.sev, tt.typ, tt.dec)
			if got := f.Allow(ev); got != tt.want {
				t.Errorf("Allow() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGlobPatterns(t *testing.T) {
	f := NewEventFilter(FilterConfig{
		IncludeTypes: []string{"honeytoken.*"},
	})

	tests := []struct {
		eventType string
		want      bool
	}{
		{"honeytoken.trigger", true},
		{"honeytoken.access", true},
		{"honeytokenX", false},
		{"command.exec", false},
	}

	for _, tt := range tests {
		t.Run(tt.eventType, func(t *testing.T) {
			ev := makeEvent("info", tt.eventType, "decoy-01")
			if got := f.Allow(ev); got != tt.want {
				t.Errorf("Allow() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDefaultMinSeverity(t *testing.T) {
	f := NewEventFilter(FilterConfig{MinSeverity: ""})
	if f.MinSeverity != "info" {
		t.Errorf("default MinSeverity = %q, want %q", f.MinSeverity, "info")
	}
	// Info min should allow everything including missing severity
	if !f.Allow(makeEvent("", "command.exec", "decoy-01")) {
		t.Error("default severity filter should allow events with missing severity")
	}
}
