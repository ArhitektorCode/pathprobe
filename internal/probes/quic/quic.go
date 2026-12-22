package quic

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/ArhitektorCode/pathprobe/internal/probe"
)

const (
	DefaultTimeout  = 5 * time.Second
	DefaultMaxBytes = 32 * 1024
)

// Outcome classifies a single QUIC / HTTP/3 reachability check.
type Outcome string

const (
	OutcomeOK              Outcome = "ok"
	OutcomeHandshakeFailed Outcome = "handshake_failed"
	OutcomeStreamFailed    Outcome = "stream_failed"
	OutcomeHTTPFailed      Outcome = "http_failed"
)

// Target describes an HTTP/3 endpoint to probe over UDP/QUIC.
type Target struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// Config configures the QUIC / HTTP/3 probe.
type Config struct {
	Targets   []Target
	Timeout   time.Duration
	MaxBytes  int64
	TLSConfig *tls.Config
}

// TargetReport holds timing and outcome telemetry for a single QUIC endpoint.
type TargetReport struct {
	Label       string  `json:"label"`
	URL         string  `json:"url"`
	Outcome     Outcome `json:"outcome"`
	Protocol    string  `json:"protocol,omitempty"`
	HTTPStatus  int     `json:"http_status,omitempty"`
	HandshakeMs int64   `json:"handshake_ms,omitempty"`
	TotalMs     int64   `json:"total_ms"`
	BytesRead   int64   `json:"bytes_read"`
	Error       string  `json:"error,omitempty"`
}

// Details is attached to probe.Result.Details.
type Details struct {
	Targets []TargetReport `json:"targets"`
}

// Probe verifies UDP/443 QUIC handshake and HTTP/3 stream delivery.
type Probe struct {
	cfg Config
}

// DefaultTargets returns reliable public HTTP/3 endpoints.
func DefaultTargets() []Target {
	return []Target{
		{
			Label: "cloudflare-quic",
			URL:   "https://www.cloudflare.com/cdn-cgi/trace",
		},
		{
			Label: "google-quic",
			URL:   "https://www.google.com/generate_204",
		},
		{
			Label: "cloudflare-h3",
			URL:   "https://cloudflare-quic.com/",
		},
	}
}

// New creates a configured QUIC/HTTP3 probe.
func New(cfg Config) *Probe {
	if len(cfg.Targets) == 0 {
		cfg.Targets = DefaultTargets()
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = DefaultMaxBytes
	}
	return &Probe{cfg: cfg}
}

// Name returns the probe identifier.
func (p *Probe) Name() string {
	return "quic"
}

// Run checks QUIC/HTTP3 connectivity across all configured targets.
func (p *Probe) Run(ctx context.Context) (probe.Result, error) {
	if err := ctx.Err(); err != nil {
		return probe.Result{}, err
	}

	start := time.Now()
	reports := make([]TargetReport, 0, len(p.cfg.Targets))

	var (
		okCount         int
		handshakeFailed int
		streamFailed    int
		httpFailed      int
	)

	for _, target := range p.cfg.Targets {
		if err := ctx.Err(); err != nil {
			return probe.Result{}, err
		}
		rep, err := p.checkTarget(ctx, target)
		if err != nil {
			return probe.Result{}, err
		}
		reports = append(reports, rep)
		switch rep.Outcome {
		case OutcomeOK:
			okCount++
		case OutcomeHandshakeFailed:
			handshakeFailed++
		case OutcomeStreamFailed:
			streamFailed++
		case OutcomeHTTPFailed:
			httpFailed++
		}
	}

	status := probe.StatusOK
	summary := fmt.Sprintf("QUIC/HTTP3 passed on %d/%d targets", okCount, len(reports))
	var recs []string

	switch {
	case okCount == 0 && handshakeFailed == len(reports):
		status = probe.StatusFail
		summary = fmt.Sprintf("QUIC/UDP handshakes failed on all %d targets", len(reports))
		recs = append(recs,
			"UDP/443 or QUIC appears blocked on this network; prefer TCP-based transports (TLS/Reality/HTTP2) over QUIC/Hysteria2.",
		)
	case okCount == 0 && httpFailed == len(reports):
		status = probe.StatusWarn
		summary = fmt.Sprintf("QUIC handshakes succeeded, but all %d targets returned HTTP 4xx/5xx", len(reports))
	case okCount == 0 && handshakeFailed+streamFailed > 0:
		status = probe.StatusFail
		summary = fmt.Sprintf("QUIC/HTTP3 failed on all %d targets (%d handshake, %d stream, %d HTTP)", len(reports), handshakeFailed, streamFailed, httpFailed)
		recs = append(recs, "QUIC traffic is blocked or heavily impaired; avoid relying solely on QUIC/UDP transports.")
	case okCount < len(reports):
		status = probe.StatusWarn
		summary = fmt.Sprintf("QUIC/HTTP3 partially degraded: %d/%d passed (%d handshake, %d stream, %d HTTP)", okCount, len(reports), handshakeFailed, streamFailed, httpFailed)
		if handshakeFailed+streamFailed > 0 {
			recs = append(recs, "Partial QUIC degradation detected; keep a TCP fallback transport available.")
		}
	}

	dur := time.Since(start)
	return probe.Result{
		Name:       p.Name(),
		Status:     status,
		Summary:    summary,
		Duration:   dur,
		DurationMs: dur.Milliseconds(),
		Metrics: map[string]any{
			"targets_total":    len(reports),
			"targets_ok":       okCount,
			"handshake_failed": handshakeFailed,
			"stream_failed":    streamFailed,
			"http_failed":      httpFailed,
		},
		Details:         Details{Targets: reports},
		Recommendations: recs,
	}, nil
}

func (p *Probe) checkTarget(ctx context.Context, target Target) (rep TargetReport, err error) {
	parsedURL, err := url.Parse(strings.TrimSpace(target.URL))
	if err != nil || parsedURL.Host == "" {
		return TargetReport{}, fmt.Errorf("invalid QUIC target URL %q", target.URL)
	}
	if !strings.EqualFold(parsedURL.Scheme, "https") {
		return TargetReport{}, fmt.Errorf("QUIC target URL %q must use https scheme", target.URL)
	}

	label := strings.TrimSpace(target.Label)
	if label == "" {
		label = parsedURL.String()
	}
	rep = TargetReport{
		Label: label,
		URL:   parsedURL.String(),
	}

	start := time.Now()
	defer func() {
		rep.TotalMs = time.Since(start).Milliseconds()
	}()

	var (
		handshakeDone atomic.Bool
		handshakeMs   atomic.Int64
	)

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if p.cfg.TLSConfig != nil {
		tlsCfg = p.cfg.TLSConfig.Clone()
	}

	tr := &http3.Transport{
		TLSClientConfig: tlsCfg,
		QUICConfig: &quicgo.Config{
			HandshakeIdleTimeout: p.cfg.Timeout,
			MaxIdleTimeout:       p.cfg.Timeout,
		},
		Dial: func(dialCtx context.Context, addr string, tCfg *tls.Config, qCfg *quicgo.Config) (*quicgo.Conn, error) {
			hsStart := time.Now()
			conn, dialErr := quicgo.DialAddr(dialCtx, addr, tCfg, qCfg)
			if dialErr == nil {
				handshakeDone.Store(true)
				handshakeMs.Store(time.Since(hsStart).Milliseconds())
			}
			return conn, dialErr
		},
	}
	defer func() {
		_ = tr.Close()
	}()

	reqCtx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return TargetReport{}, fmt.Errorf("invalid QUIC target URL %q: %w", target.URL, err)
	}
	req.Header.Set("User-Agent", "pathprobe/0.1")

	// Do not follow redirects onto a second host so handshake vs stream failures
	// strictly correspond to the configured target.
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, doErr := client.Do(req)
	if doErr != nil {
		if ctx.Err() != nil {
			return TargetReport{}, ctx.Err()
		}
		rep.HandshakeMs = handshakeMs.Load()
		rep.Error = doErr.Error()
		if handshakeDone.Load() {
			rep.Outcome = OutcomeStreamFailed
		} else {
			rep.Outcome = OutcomeHandshakeFailed
		}
		return rep, nil
	}
	defer resp.Body.Close()

	rep.HandshakeMs = handshakeMs.Load()
	rep.Protocol = resp.Proto
	rep.HTTPStatus = resp.StatusCode

	n, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, p.cfg.MaxBytes))
	rep.BytesRead = n
	if readErr != nil {
		if ctx.Err() != nil {
			return TargetReport{}, ctx.Err()
		}
		rep.Outcome = OutcomeStreamFailed
		rep.Error = readErr.Error()
		return rep, nil
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		rep.Outcome = OutcomeHTTPFailed
		rep.Error = fmt.Sprintf("unexpected HTTP/3 status %d", resp.StatusCode)
		return rep, nil
	}

	rep.Outcome = OutcomeOK
	return rep, nil
}
