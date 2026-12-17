package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func threat(sev string) Threat {
	return Threat{
		ID: "t1", Kind: "DDoS Burst", Severity: sev,
		Desc: "test burst", Src: "1.2.3.4", SrcCountry: "CN",
		TS: float64(time.Now().Unix()),
	}
}

func waitCalls(counter *int32) int {
	for i := 0; i < 50; i++ {
		if atomic.LoadInt32(counter) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return int(atomic.LoadInt32(counter))
}

func TestWebhookReceivesCritical(t *testing.T) {
	var calls int32
	var lastMsg string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		lastMsg = body["text"]
		w.WriteHeader(200)
	}))
	defer srv.Close()

	a := newAlerter(alertConfig{WebhookURL: srv.URL, MinSev: "high"})
	a.Dispatch(threat("critical"))

	if waitCalls(&calls) == 0 {
		t.Fatal("webhook not called for critical threat")
	}
	if lastMsg == "" {
		t.Fatal("webhook payload missing text field")
	}
}

func TestSeverityFilterSuppresses(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
	}))
	defer srv.Close()

	a := newAlerter(alertConfig{WebhookURL: srv.URL, MinSev: "high"})
	a.Dispatch(threat("medium")) // below threshold
	a.Dispatch(threat("low"))    // below threshold

	time.Sleep(300 * time.Millisecond)
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("severity filter failed: %d calls for medium/low with MinSev=high", got)
	}
}

func TestSeverityRank(t *testing.T) {
	cases := map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3, "unknown": 0}
	for sev, want := range cases {
		if got := severityRank(sev); got != want {
			t.Errorf("severityRank(%q) = %d, want %d", sev, got, want)
		}
	}
}

func TestDisabledChannelsNoPanic(t *testing.T) {
	a := newAlerter(alertConfig{MinSev: "low"})
	if ch := a.cfg.enabled(); len(ch) != 0 {
		t.Fatalf("expected no channels, got %v", ch)
	}
	a.Dispatch(threat("critical")) // must not panic, must not block
	time.Sleep(100 * time.Millisecond)
}
