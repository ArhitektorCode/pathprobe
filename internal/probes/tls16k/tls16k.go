package tls16k

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ArhitektorCode/pathprobe/internal/probe"
)

const (
	DefaultTargetBytes    = 64 * 1024
	DefaultChunkSize      = 4 * 1024
	DefaultConnectTimeout = 5 * time.Second
	DefaultChunkTimeout   = 4 * time.Second

	cutoffLowBytes  = 8 * 1024
	cutoffHighBytes = 36 * 1024
)

// Outcome classifies the result of a single streaming TLS payload check.
type Outcome string

const (
	OutcomeOK            Outcome = "ok"
	OutcomeShortBody     Outcome = "short_body"
	OutcomeStalled       Outcome = "stalled"
	OutcomeReset         Outcome = "reset"
	OutcomeConnectFailed Outcome = "connect_failed"
	OutcomeTLSFailed     Outcome = "tls_failed"
	OutcomeHTTPFailed    Outcome = "http_failed"
	OutcomeReadError     Outcome = "read_error"
)

// Target describes an HTTPS endpoint to stream bytes from.
type Target struct {
	Label    string `json:"label"`
	URL      string `json:"url"`
	UseRange bool   `json:"use_range,omitempty"`
}

// Config configures the TLS 16KB cutoff probe.
type Config struct {
	Targets        []Target
	TargetBytes    int
	ChunkSize      int
	ConnectTimeout time.Duration
	ChunkTimeout   time.Duration
	TLSConfig      *tls.Config
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// TargetReport holds detailed telemetry for a single target check.
type TargetReport struct {
	Label             string  `json:"label"`
	URL               string  `json:"url"`
	Outcome           Outcome `json:"outcome"`
	TLSVersion        string  `json:"tls_version,omitempty"`
	ALPN              string  `json:"alpn,omitempty"`
	HTTPStatus        int     `json:"http_status,omitempty"`
	BytesRead         int     `json:"bytes_read"`
	TargetBytes       int     `json:"target_bytes"`
	TTFBMs            int64   `json:"ttfb_ms,omitempty"`
	TotalMs           int64   `json:"total_ms"`
	First16KSpeedKBps float64 `json:"first_16k_kbps,omitempty"`
	After16KSpeedKBps float64 `json:"after_16k_kbps,omitempty"`
	Cutoff16KDetected bool    `json:"cutoff_16k_detected"`
	Error             string  `json:"error,omitempty"`
}

// Details is attached to probe.Result.Details.
type Details struct {
	Targets []TargetReport `json:"targets"`
}

// Probe checks whether HTTPS/TLS streams pass beyond the 16-32KB boundary without stalling or resetting.
type Probe struct {
	cfg Config
}

// DefaultTargets returns stable HTTPS endpoints that serve at least 64KB of payload.
func DefaultTargets() []Target {
	return []Target{
		{
			Label: "cloudflare-speed",
			URL:   "https://speed.cloudflare.com/__down?bytes=131072",
		},
		{
			Label: "jsdelivr-cdn",
			URL:   "https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js",
		},
		{
			Label: "google-cdn",
			URL:   "https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js",
		},
		{
			Label:    "hetzner-vps",
			URL:      "https://ash-speed.hetzner.com/100MB.bin",
			UseRange: true,
		},
	}
}

// New creates a configured TLS 16KB cutoff probe.
func New(cfg Config) *Probe {
	if len(cfg.Targets) == 0 {
		cfg.Targets = DefaultTargets()
	}
	if cfg.TargetBytes <= 0 {
		cfg.TargetBytes = DefaultTargetBytes
	}
	if cfg.ChunkSize <= 0 {
		cfg.ChunkSize = DefaultChunkSize
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = DefaultConnectTimeout
	}
	if cfg.ChunkTimeout <= 0 {
		cfg.ChunkTimeout = DefaultChunkTimeout
	}
	return &Probe{cfg: cfg}
}

// Name returns the probe identifier.
func (p *Probe) Name() string {
	return "tls16k"
}

// Run executes the streaming TLS test across all configured targets.
func (p *Probe) Run(ctx context.Context) (probe.Result, error) {
	if err := ctx.Err(); err != nil {
		return probe.Result{}, err
	}

	start := time.Now()
	reports := make([]TargetReport, 0, len(p.cfg.Targets))

	var (
		okCount     int
		shortCount  int
		cutoffCount int
		failCount   int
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
		switch {
		case rep.Cutoff16KDetected:
			cutoffCount++
			failCount++
		case rep.Outcome == OutcomeOK:
			okCount++
		case rep.Outcome == OutcomeShortBody:
			shortCount++
		default:
			failCount++
		}
	}

	targetSizeLabel := formatByteSize(p.cfg.TargetBytes)
	status := probe.StatusOK
	summary := fmt.Sprintf("all %d/%d HTTPS targets transferred %s cleanly", okCount, len(reports), targetSizeLabel)
	var recs []string

	switch {
	case cutoffCount > 0:
		status = probe.StatusFail
		summary = fmt.Sprintf("16-32KB TLS cutoff detected on %d/%d targets (%d passed)", cutoffCount, len(reports), okCount)
		recs = append(recs,
			"Stateful middlebox interference around 16-32KB detected; test target SNIs with payload verification before deploying Reality/TLS transports.",
			"Consider alternative endpoints/ASNs or split HTTP/2-HTTP/3 transports if direct TLS connections stall.",
		)
	case okCount == 0 && shortCount == 0:
		status = probe.StatusFail
		summary = fmt.Sprintf("all %d HTTPS targets failed to transfer payload", len(reports))
		recs = append(recs, "Verify outbound TCP/443 connectivity and system trust store.")
	case okCount == 0 && shortCount > 0:
		status = probe.StatusWarn
		summary = fmt.Sprintf("0/%d HTTPS targets reached %s (%d returned shorter bodies, %d failed)", len(reports), targetSizeLabel, shortCount, failCount)
		recs = append(recs, "Endpoints returned fewer bytes than required to rule out a 16-32KB cutoff; test with larger HTTPS targets.")
	case failCount > 0 || shortCount > 0:
		status = probe.StatusWarn
		summary = fmt.Sprintf("%d/%d HTTPS targets transferred %s (%d short, %d failed)", okCount, len(reports), targetSizeLabel, shortCount, failCount)
		recs = append(recs, "Some endpoints failed or returned incomplete payloads; inspect per-target details.")
	}

	dur := time.Since(start)
	return probe.Result{
		Name:       p.Name(),
		Status:     status,
		Summary:    summary,
		Duration:   dur,
		DurationMs: dur.Milliseconds(),
		Metrics: map[string]any{
			"targets_total":  len(reports),
			"targets_ok":     okCount,
			"targets_short":  shortCount,
			"targets_failed": failCount,
			"cutoff_16k":     cutoffCount,
			"target_bytes":   p.cfg.TargetBytes,
		},
		Details:         Details{Targets: reports},
		Recommendations: recs,
	}, nil
}

var errRedirectRejected = errors.New("redirect rejected")

func (p *Probe) checkTarget(ctx context.Context, target Target) (rep TargetReport, err error) {
	parsedURL, err := url.Parse(strings.TrimSpace(target.URL))
	if err != nil || parsedURL.Host == "" {
		return TargetReport{}, fmt.Errorf("invalid target URL %q", target.URL)
	}
	if !strings.EqualFold(parsedURL.Scheme, "https") {
		return TargetReport{}, fmt.Errorf("target URL %q must use https scheme", target.URL)
	}

	label := strings.TrimSpace(target.Label)
	if label == "" {
		label = parsedURL.String()
	}
	rep = TargetReport{
		Label:       label,
		URL:         parsedURL.String(),
		TargetBytes: p.cfg.TargetBytes,
	}

	start := time.Now()
	defer func() {
		rep.TotalMs = time.Since(start).Milliseconds()
	}()

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if p.cfg.TLSConfig != nil {
		tlsCfg = p.cfg.TLSConfig.Clone()
	}

	dialer := &net.Dialer{Timeout: p.cfg.ConnectTimeout}
	dialCtx := p.cfg.DialContext
	if dialCtx == nil {
		dialCtx = dialer.DialContext
	}

	// Disable gzip so read bytes closely track encrypted wire payload size.
	transport := &http.Transport{
		DialContext:           dialCtx,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   p.cfg.ConnectTimeout,
		ResponseHeaderTimeout: p.cfg.ConnectTimeout,
	}
	defer transport.CloseIdleConnections()

	var (
		traceMu         sync.Mutex
		tlsVersion      string
		alpn            string
		firstByte       time.Time
		tlsDone         atomic.Bool
		connectTimedOut atomic.Bool
		chunkTimedOut   atomic.Bool
	)

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("%w: refusing downgrade from HTTPS to non-HTTPS", errRedirectRejected)
			}
			if len(via) >= 3 {
				return fmt.Errorf("%w: stopped after 3 redirects", errRedirectRejected)
			}
			// Reset per-hop state synchronously before the next request starts so redirect
			// responses never skew the final hop's TTFB, speed, or TLS error classification.
			traceMu.Lock()
			firstByte = time.Time{}
			traceMu.Unlock()
			tlsDone.Store(false)
			return nil
		},
	}

	reqCtx, cancelReq := context.WithCancelCause(ctx)
	defer cancelReq(nil)

	trace := &httptrace.ClientTrace{
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			if err == nil {
				tlsDone.Store(true)
				traceMu.Lock()
				tlsVersion = tlsVersionName(state.Version)
				alpn = state.NegotiatedProtocol
				traceMu.Unlock()
			}
		},
		GotFirstResponseByte: func() {
			traceMu.Lock()
			if firstByte.IsZero() {
				firstByte = time.Now()
			}
			traceMu.Unlock()
		},
	}

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(reqCtx, trace), http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return TargetReport{}, fmt.Errorf("invalid target URL %q: %w", target.URL, err)
	}
	req.Header.Set("User-Agent", "pathprobe/0.1")
	if target.UseRange {
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", p.cfg.TargetBytes-1))
	}

	// Gate connect timeout cancellation with phaseMu so a late timer callback
	// can never cancel reqCtx after client.Do has already transitioned to body reading.
	var (
		phaseMu   sync.Mutex
		inConnect = true
	)
	connectTimer := time.AfterFunc(p.cfg.ConnectTimeout, func() {
		phaseMu.Lock()
		if inConnect {
			connectTimedOut.Store(true)
			cancelReq(context.DeadlineExceeded)
		}
		phaseMu.Unlock()
	})

	resp, doErr := client.Do(req)

	phaseMu.Lock()
	inConnect = false
	phaseMu.Unlock()
	connectTimer.Stop()

	traceMu.Lock()
	rep.TLSVersion = tlsVersion
	rep.ALPN = alpn
	fbTime := firstByte
	traceMu.Unlock()

	if doErr == nil && connectTimedOut.Load() {
		_ = resp.Body.Close()
		doErr = context.DeadlineExceeded
	}

	if doErr != nil {
		if ctx.Err() != nil {
			return TargetReport{}, ctx.Err()
		}
		rep.Error = doErr.Error()
		switch {
		case connectTimedOut.Load():
			rep.Outcome = OutcomeConnectFailed
			rep.Error = fmt.Sprintf("connect timeout after %s", p.cfg.ConnectTimeout)
		case errors.Is(doErr, errRedirectRejected):
			rep.Outcome = OutcomeHTTPFailed
		case isResetError(doErr):
			rep.Outcome = OutcomeReset
		case !tlsDone.Load() && isTLSError(doErr):
			rep.Outcome = OutcomeTLSFailed
		default:
			rep.Outcome = OutcomeConnectFailed
		}
		return rep, nil
	}
	defer resp.Body.Close()

	rep.HTTPStatus = resp.StatusCode
	if !fbTime.IsZero() {
		rep.TTFBMs = fbTime.Sub(start).Milliseconds()
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rep.Outcome = OutcomeHTTPFailed
		rep.Error = fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)
		return rep, nil
	}
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusResetContent {
		rep.Outcome = OutcomeShortBody
		rep.Error = fmt.Sprintf("HTTP %d returned no body", resp.StatusCode)
		return rep, nil
	}

	// Resetting a single watchdog timer on every received chunk detects stalls
	// uniformly across HTTP/1.1 and HTTP/2 without spawning per-read goroutines.
	chunkTimer := time.AfterFunc(p.cfg.ChunkTimeout, func() {
		chunkTimedOut.Store(true)
		cancelReq(context.DeadlineExceeded)
	})
	defer chunkTimer.Stop()

	buf := make([]byte, p.cfg.ChunkSize)
	bodyStart := time.Now()
	speedOrigin := bodyStart
	if !fbTime.IsZero() && fbTime.Before(bodyStart) {
		speedOrigin = fbTime
	}

	var (
		totalRead   int
		at16K       time.Time
		bytesAt16K  int
		crossed16KB bool
	)

	for totalRead < p.cfg.TargetBytes {
		remaining := p.cfg.TargetBytes - totalRead
		readSlice := buf
		if remaining < len(readSlice) {
			readSlice = buf[:remaining]
		}

		n, readErr := resp.Body.Read(readSlice)
		if n > 0 {
			chunkTimer.Reset(p.cfg.ChunkTimeout)
			totalRead += n
			if !crossed16KB && totalRead >= 16*1024 {
				crossed16KB = true
				at16K = time.Now()
				bytesAt16K = totalRead
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			if ctx.Err() != nil {
				return TargetReport{}, ctx.Err()
			}
			rep.BytesRead = totalRead
			rep.Error = readErr.Error()
			switch {
			case chunkTimedOut.Load():
				rep.Outcome = OutcomeStalled
				rep.Error = fmt.Sprintf("stream stalled after %d bytes (no data for %s)", totalRead, p.cfg.ChunkTimeout)
			case isResetError(readErr):
				rep.Outcome = OutcomeReset
			default:
				rep.Outcome = OutcomeReadError
			}
			if isCutoffRange(totalRead) && (rep.Outcome == OutcomeStalled || rep.Outcome == OutcomeReset) {
				rep.Cutoff16KDetected = true
			}
			fillSpeeds(&rep, speedOrigin, at16K, time.Now(), bytesAt16K, totalRead, crossed16KB)
			return rep, nil
		}
	}

	bodyEnd := time.Now()
	rep.BytesRead = totalRead
	fillSpeeds(&rep, speedOrigin, at16K, bodyEnd, bytesAt16K, totalRead, crossed16KB)

	if totalRead >= p.cfg.TargetBytes {
		rep.Outcome = OutcomeOK
	} else {
		rep.Outcome = OutcomeShortBody
		rep.Error = fmt.Sprintf("received only %d of %d bytes before EOF", totalRead, p.cfg.TargetBytes)
	}
	return rep, nil
}

func fillSpeeds(rep *TargetReport, speedOrigin, at16K, bodyEnd time.Time, bytesAt16K, totalRead int, crossed16KB bool) {
	if crossed16KB {
		d1 := at16K.Sub(speedOrigin).Seconds()
		if d1 > 0 {
			rep.First16KSpeedKBps = round1((float64(bytesAt16K) / 1024.0) / d1)
		}
		if totalRead > bytesAt16K {
			d2 := bodyEnd.Sub(at16K).Seconds()
			if d2 > 0 {
				rep.After16KSpeedKBps = round1((float64(totalRead-bytesAt16K) / 1024.0) / d2)
			}
		}
	}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func formatByteSize(n int) string {
	if n >= 1024 && n%1024 == 0 {
		return fmt.Sprintf("%dKB", n/1024)
	}
	if n >= 1024 {
		return fmt.Sprintf("%.1fKB", float64(n)/1024.0)
	}
	return fmt.Sprintf("%dB", n)
}

func isCutoffRange(n int) bool {
	return n >= cutoffLowBytes && n <= cutoffHighBytes
}

func isResetError(err error) bool {
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "forcibly closed") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "rst_stream") ||
		strings.Contains(msg, "stream error") ||
		strings.Contains(msg, "unexpected eof")
}

func isTLSError(err error) bool {
	var recordErr tls.RecordHeaderError
	if errors.As(err, &recordErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "tls:") || strings.Contains(msg, "x509:")
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return ""
	}
}
