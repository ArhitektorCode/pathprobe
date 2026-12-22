package tls16k

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ArhitektorCode/pathprobe/internal/probe"
)

func TestTLS16KCleanTransferHTTP2AndRange(t *testing.T) {
	var gotRange string
	payload := bytes.Repeat([]byte("A"), 96*1024)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRange = r.Header.Get("Range")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(payload[:64*1024])
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	p := New(Config{
		Targets:        []Target{{Label: "local-h2", URL: srv.URL, UseRange: true}},
		TargetBytes:    64 * 1024,
		ConnectTimeout: 2 * time.Second,
		ChunkTimeout:   2 * time.Second,
		TLSConfig:      &tls.Config{InsecureSkipVerify: true},
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusOK {
		t.Fatalf("Status = %q, want %q (summary: %s)", res.Status, probe.StatusOK, res.Summary)
	}
	if gotRange != "bytes=0-65535" {
		t.Fatalf("Range header = %q, want %q", gotRange, "bytes=0-65535")
	}

	details := res.Details.(Details)
	rep := details.Targets[0]
	if rep.Outcome != OutcomeOK {
		t.Fatalf("Outcome = %q, want %q", rep.Outcome, OutcomeOK)
	}
	if rep.BytesRead != 64*1024 {
		t.Fatalf("BytesRead = %d, want %d", rep.BytesRead, 64*1024)
	}
	if rep.ALPN != "h2" {
		t.Fatalf("ALPN = %q, want h2", rep.ALPN)
	}
	if rep.Cutoff16KDetected {
		t.Fatal("Cutoff16KDetected = true, want false")
	}
}

func TestTLS16KShortBodyAnd204AreNotOK(t *testing.T) {
	shortSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tiny captive page"))
	}))
	defer shortSrv.Close()

	noContentSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer noContentSrv.Close()

	p := New(Config{
		Targets: []Target{
			{Label: "short", URL: shortSrv.URL},
			{Label: "no-content", URL: noContentSrv.URL},
		},
		TargetBytes:    64 * 1024,
		ConnectTimeout: 2 * time.Second,
		ChunkTimeout:   2 * time.Second,
		TLSConfig:      &tls.Config{InsecureSkipVerify: true},
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusWarn {
		t.Fatalf("Status = %q, want %q (summary=%s)", res.Status, probe.StatusWarn, res.Summary)
	}
	for _, rep := range res.Details.(Details).Targets {
		if rep.Outcome != OutcomeShortBody {
			t.Fatalf("target %s Outcome = %q, want %q", rep.Label, rep.Outcome, OutcomeShortBody)
		}
	}
}

func TestTLS16KRefusesHTTPDowngradeAndInvalidScheme(t *testing.T) {
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("P"), 64*1024))
	}))
	defer plainSrv.Close()

	redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainSrv.URL, http.StatusFound)
	}))
	defer redirectSrv.Close()

	p := New(Config{
		Targets:        []Target{{Label: "downgrade", URL: redirectSrv.URL}},
		TargetBytes:    64 * 1024,
		ConnectTimeout: 2 * time.Second,
		ChunkTimeout:   2 * time.Second,
		TLSConfig:      &tls.Config{InsecureSkipVerify: true},
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want %q", res.Status, probe.StatusFail)
	}
	rep := res.Details.(Details).Targets[0]
	if rep.Outcome != OutcomeHTTPFailed {
		t.Fatalf("Outcome = %q, want %q", rep.Outcome, OutcomeHTTPFailed)
	}
	if !strings.Contains(strings.ToLower(rep.Error), "non-https") {
		t.Fatalf("expected non-HTTPS redirect error, got %q", rep.Error)
	}

	// Non-HTTPS input URL must fail immediately as invalid configuration.
	badProbe := New(Config{
		Targets: []Target{{Label: "plain", URL: plainSrv.URL}},
	})
	if _, err := badProbe.Run(context.Background()); err == nil {
		t.Fatal("expected error for http:// target URL")
	}
}

func TestTLS16KDetectsStallAt16KB(t *testing.T) {
	release := make(chan struct{})
	defer close(release)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "65536")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("B"), 16*1024))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	p := New(Config{
		Targets:        []Target{{Label: "local-stall", URL: srv.URL}},
		TargetBytes:    64 * 1024,
		ConnectTimeout: 2 * time.Second,
		ChunkTimeout:   250 * time.Millisecond,
		TLSConfig:      &tls.Config{InsecureSkipVerify: true},
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want %q", res.Status, probe.StatusFail)
	}

	details := res.Details.(Details)
	rep := details.Targets[0]
	if rep.Outcome != OutcomeStalled {
		t.Fatalf("Outcome = %q, want %q (err=%s)", rep.Outcome, OutcomeStalled, rep.Error)
	}
	if !rep.Cutoff16KDetected {
		t.Fatalf("expected Cutoff16KDetected=true, bytesRead=%d", rep.BytesRead)
	}
	if rep.TotalMs < 150 {
		t.Fatalf("TotalMs = %d, want >= 150ms after 250ms stall timeout", rep.TotalMs)
	}
}

func TestTLS16KDetectsResetAt16KB(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "65536")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("C"), 16*1024))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			conn, _, err := hj.Hijack()
			if err == nil {
				_ = conn.Close()
			}
		}
	}))
	defer srv.Close()

	p := New(Config{
		Targets:        []Target{{Label: "local-reset", URL: srv.URL}},
		TargetBytes:    64 * 1024,
		ConnectTimeout: 2 * time.Second,
		ChunkTimeout:   1 * time.Second,
		TLSConfig:      &tls.Config{InsecureSkipVerify: true},
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want %q", res.Status, probe.StatusFail)
	}

	rep := res.Details.(Details).Targets[0]
	if rep.Outcome != OutcomeReset {
		t.Fatalf("Outcome = %q, want %q (err=%s)", rep.Outcome, OutcomeReset, rep.Error)
	}
	if !rep.Cutoff16KDetected {
		t.Fatalf("expected Cutoff16KDetected=true, bytesRead=%d", rep.BytesRead)
	}
}

func TestTLS16KHTTPNon2xxFails(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer srv.Close()

	p := New(Config{
		Targets:        []Target{{Label: "403", URL: srv.URL}},
		TargetBytes:    64 * 1024,
		ConnectTimeout: 2 * time.Second,
		ChunkTimeout:   1 * time.Second,
		TLSConfig:      &tls.Config{InsecureSkipVerify: true},
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want %q", res.Status, probe.StatusFail)
	}
	if got := res.Details.(Details).Targets[0].Outcome; got != OutcomeHTTPFailed {
		t.Fatalf("Outcome = %q, want %q", got, OutcomeHTTPFailed)
	}
}

func TestTLS16KRespectsCallerCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	p := New(Config{
		Targets: []Target{{Label: "canceled", URL: "https://127.0.0.1:1"}},
	})
	if _, err := p.Run(ctx); err == nil {
		t.Fatal("expected context cancellation error")
	}
}
