package main

import (
	"log/slog"
	"os"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/client_golang/prometheus"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

// collectGaugeValue reads the current value of the siem_circuit_breaker_state
// gauge for the given sink label.
func collectGaugeValue(t *testing.T, sink string) float64 {
	t.Helper()
	gauge := circuitBreakerStateGauge.WithLabelValues(sink)
	m := &dto.Metric{}
	if err := gauge.(prometheus.Metric).Write(m); err != nil {
		t.Fatalf("failed to read gauge: %v", err)
	}
	return m.GetGauge().GetValue()
}

func TestCircuitBreaker_StartsInClosedState(t *testing.T) {
	cb := NewCircuitBreakerForSink("test-closed", 5, 2, 30*time.Second, testLogger())
	if cb.State() != CircuitClosed {
		t.Errorf("expected closed, got %s", cb.State())
	}
	if got := collectGaugeValue(t, "test-closed"); got != 0 {
		t.Errorf("expected gauge=0 (closed), got %v", got)
	}
}

func TestCircuitBreaker_OpensAfterThreshold(t *testing.T) {
	cb := NewCircuitBreakerForSink("test-open", 3, 2, 30*time.Second, testLogger())

	// Allow and record failures up to the threshold
	for i := 0; i < 3; i++ {
		if !cb.Allow() {
			t.Fatalf("should allow in closed state, iteration %d", i)
		}
		cb.RecordFailure()
	}

	if cb.State() != CircuitOpen {
		t.Errorf("expected open after 3 failures, got %s", cb.State())
	}
	if got := collectGaugeValue(t, "test-open"); got != 1 {
		t.Errorf("expected gauge=1 (open), got %v", got)
	}

	// Should reject while open
	if cb.Allow() {
		t.Error("should not allow in open state before timeout")
	}
}

func TestCircuitBreaker_SuccessResetsFailureCount(t *testing.T) {
	cb := NewCircuitBreakerForSink("test-reset", 3, 2, 30*time.Second, testLogger())

	// Record 2 failures (below threshold), then a success
	cb.RecordFailure()
	cb.RecordFailure()
	cb.RecordSuccess() // resets failure count

	// Now 2 more failures should not trip it (count should be 2, not 4)
	cb.RecordFailure()
	cb.RecordFailure()

	if cb.State() != CircuitClosed {
		t.Errorf("expected still closed after success reset, got %s", cb.State())
	}

	// One more failure should trip it
	cb.RecordFailure()
	if cb.State() != CircuitOpen {
		t.Errorf("expected open after 3 consecutive failures, got %s", cb.State())
	}
}

func TestCircuitBreaker_TransitionsToHalfOpen(t *testing.T) {
	cb := NewCircuitBreakerForSink("test-halfopen", 2, 2, 50*time.Millisecond, testLogger())

	// Trip the breaker
	cb.RecordFailure()
	cb.RecordFailure()
	if cb.State() != CircuitOpen {
		t.Fatalf("expected open, got %s", cb.State())
	}

	// Wait for the cooldown
	time.Sleep(60 * time.Millisecond)

	// Allow should transition to half-open and return true
	if !cb.Allow() {
		t.Error("should allow after cooldown (half-open)")
	}
	if cb.State() != CircuitHalfOpen {
		t.Errorf("expected half-open, got %s", cb.State())
	}
	if got := collectGaugeValue(t, "test-halfopen"); got != 2 {
		t.Errorf("expected gauge=2 (half-open), got %v", got)
	}
}

func TestCircuitBreaker_HalfOpenClosesAfterSuccessThreshold(t *testing.T) {
	cb := NewCircuitBreakerForSink("test-ho-close", 2, 2, 50*time.Millisecond, testLogger())

	// Trip the breaker
	cb.RecordFailure()
	cb.RecordFailure()

	// Wait for cooldown -> half-open
	time.Sleep(60 * time.Millisecond)
	cb.Allow()

	// Record enough successes to close
	cb.RecordSuccess()
	if cb.State() != CircuitHalfOpen {
		t.Errorf("expected still half-open after 1 success, got %s", cb.State())
	}

	cb.RecordSuccess()
	if cb.State() != CircuitClosed {
		t.Errorf("expected closed after 2 successes, got %s", cb.State())
	}
	if got := collectGaugeValue(t, "test-ho-close"); got != 0 {
		t.Errorf("expected gauge=0 (closed), got %v", got)
	}
}

func TestCircuitBreaker_HalfOpenReopensOnFailure(t *testing.T) {
	cb := NewCircuitBreakerForSink("test-ho-reopen", 2, 2, 50*time.Millisecond, testLogger())

	// Trip the breaker
	cb.RecordFailure()
	cb.RecordFailure()

	// Wait for cooldown -> half-open
	time.Sleep(60 * time.Millisecond)
	cb.Allow()

	// A single failure in half-open should reopen
	cb.RecordFailure()
	if cb.State() != CircuitOpen {
		t.Errorf("expected open after half-open failure, got %s", cb.State())
	}
	if got := collectGaugeValue(t, "test-ho-reopen"); got != 1 {
		t.Errorf("expected gauge=1 (open), got %v", got)
	}
}

func TestCircuitBreaker_DefaultThresholds(t *testing.T) {
	cb := NewCircuitBreaker(0, 0, 0, testLogger())

	// Default failure threshold is 5
	for i := 0; i < 4; i++ {
		cb.RecordFailure()
	}
	if cb.State() != CircuitClosed {
		t.Errorf("should still be closed after 4 failures with default threshold 5, got %s", cb.State())
	}
	cb.RecordFailure()
	if cb.State() != CircuitOpen {
		t.Errorf("should be open after 5 failures, got %s", cb.State())
	}
}

func TestCircuitState_String(t *testing.T) {
	tests := []struct {
		state CircuitState
		want  string
	}{
		{CircuitClosed, "closed"},
		{CircuitOpen, "open"},
		{CircuitHalfOpen, "half-open"},
		{CircuitState(99), "unknown(99)"},
	}
	for _, tc := range tests {
		if got := tc.state.String(); got != tc.want {
			t.Errorf("CircuitState(%d).String() = %q, want %q", tc.state, got, tc.want)
		}
	}
}

func TestCircuitBreaker_AllowBlocksWhileOpen(t *testing.T) {
	cb := NewCircuitBreakerForSink("test-block", 1, 1, 1*time.Hour, testLogger())

	cb.RecordFailure()
	if cb.State() != CircuitOpen {
		t.Fatalf("expected open, got %s", cb.State())
	}

	// With a 1-hour timeout, Allow should return false
	for i := 0; i < 10; i++ {
		if cb.Allow() {
			t.Fatal("should not allow while open and timeout not elapsed")
		}
	}
}

func TestCircuitBreaker_String(t *testing.T) {
	cb := NewCircuitBreaker(5, 2, 30*time.Second, testLogger())
	if cb.String() != "closed" {
		t.Errorf("String() = %q, want %q", cb.String(), "closed")
	}
}
