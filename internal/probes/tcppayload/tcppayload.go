package tcppayload

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ArhitektorCode/pathprobe/internal/agent"
	"github.com/ArhitektorCode/pathprobe/internal/probe"
)

const (
	DefaultTargetBytes    = 256 * 1024
	DefaultChunkSize      = 4 * 1024
	DefaultConnectTimeout = 5 * time.Second
	DefaultChunkTimeout   = 4 * time.Second

	cutoff16Low  = 8 * 1024
	cutoff16High = 36 * 1024
	cutoff64Low  = 52 * 1024
	cutoff64High = 76 * 1024
)

// Outcome classifies the paired TCP/TLS payload transfer against a pathprobe agent.
type Outcome string

const (
	OutcomeOK            Outcome = "ok"
	OutcomeShortBody     Outcome = "short_body"
	OutcomeStalled       Outcome = "stalled"
	OutcomeReset         Outcome = "reset"
	OutcomeAuthFailed    Outcome = "auth_failed"
	OutcomePinFailed     Outcome = "pin_failed"
	OutcomeConnectFailed Outcome = "connect_failed"
	OutcomeHTTPFailed    Outcome = "http_failed"
	OutcomeReadError     Outcome = "read_error"
)

// Config configures the paired TCP/TLS payload cutoff probe.
type Config struct {
	Addr           string
	Token          string
	CertPin        string
	TargetBytes    int
	ChunkSize      int
	ConnectTimeout time.Duration
	ChunkTimeout   time.Duration
}

// Details is attached to probe.Result.Details.
type Details struct {
	Target            string  `json:"target"`
	Outcome           Outcome `json:"outcome"`
	TLSVersion        string  `json:"tls_version,omitempty"`
	ALPN              string  `json:"alpn,omitempty"`
	PinVerified       bool    `json:"pin_verified"`
	HTTPStatus        int     `json:"http_status,omitempty"`
	BytesRead         int     `json:"bytes_read"`
	TargetBytes       int     `json:"target_bytes"`
	TTFBMs            int64   `json:"ttfb_ms,omitempty"`
	TotalMs           int64   `json:"total_ms"`
	First16KSpeedKBps float64 `json:"first_16k_kbps,omitempty"`
	After16KSpeedKBps float64 `json:"after_16k_kbps,omitempty"`
	AvgSpeedKBps      float64 `json:"avg_kbps,omitempty"`
	CutoffZone        string  `json:"cutoff_zone,omitempty"`
	Error             string  `json:"error,omitempty"`
}

// Probe streams payload over TLS/TCP from a paired pathprobe agent to detect path-specific cutoffs.
type Probe struct {
	cfg Config
}

// New creates a configured paired TCP/TLS payload probe.
func New(cfg Config) *Probe {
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
	return "tcppayload"
}

var (
	// ErrAuthFailed indicates the agent rejected the provided token (HTTP 401).
	ErrAuthFailed = errors.New("agent rejected authentication token (HTTP 401)")
	// ErrPinMismatch indicates the agent's TLS leaf certificate did not match --pin.
	ErrPinMismatch = errors.New("agent TLS certificate SHA-256 fingerprint mismatch")
)

// CheckHealth performs a fast pre-flight authenticated check against GET /v1/health.
func CheckHealth(ctx context.Context, addr, token, certPin string, timeout time.Duration) (agent.HealthResponse, error) {
	if timeout <= 0 {
		timeout = DefaultConnectTimeout
	}
	tlsCfg, err := buildAgentTLSConfig(certPin)
	if err != nil {
		return agent.HealthResponse{}, err
	}

	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	defer transport.CloseIdleConnections()

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fmt.Sprintf("https://%s/v1/health", addr), nil)
	if err != nil {
		return agent.HealthResponse{}, err
	}
	req.Header.Set(agent.HeaderTokenName, token)

	client := &http.Client{Transport: transport}
	resp, err := client.Do(req)
	if err != nil {
		return agent.HealthResponse{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return agent.HealthResponse{}, ErrAuthFailed
	}
	if resp.StatusCode != http.StatusOK {
		return agent.HealthResponse{}, fmt.Errorf("agent health returned HTTP %d", resp.StatusCode)
	}
	var health agent.HealthResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&health); err != nil {
		return agent.HealthResponse{}, fmt.Errorf("decode agent health response: %w", err)
	}
	return health, nil
}

// Run executes the streaming TLS/TCP payload check against the paired agent.
func (p *Probe) Run(ctx context.Context) (probe.Result, error) {
	if err := ctx.Err(); err != nil {
		return probe.Result{}, err
	}
	if strings.TrimSpace(p.cfg.Addr) == "" {
		return probe.Result{}, errors.New("agent address is required")
	}
	if strings.TrimSpace(p.cfg.Token) == "" {
		return probe.Result{}, errors.New("agent token is required")
	}

	tlsCfg, err := buildAgentTLSConfig(p.cfg.CertPin)
	if err != nil {
		return probe.Result{}, err
	}

	hasPin := strings.TrimSpace(p.cfg.CertPin) != ""
	start := time.Now()
	det := Details{
		Target:      p.cfg.Addr,
		TargetBytes: p.cfg.TargetBytes,
	}

	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: p.cfg.ConnectTimeout}).DialContext,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   p.cfg.ConnectTimeout,
		ResponseHeaderTimeout: p.cfg.ConnectTimeout,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	reqCtx, cancelReq := context.WithCancelCause(ctx)
	defer cancelReq(nil)

	var (
		traceMu         sync.Mutex
		tlsVersion      string
		alpn            string
		pinVerified     bool
		firstByte       time.Time
		connectTimedOut atomic.Bool
		chunkTimedOut   atomic.Bool
	)

	trace := &httptrace.ClientTrace{
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			if err == nil {
				traceMu.Lock()
				tlsVersion = tlsVersionName(state.Version)
				alpn = state.NegotiatedProtocol
				pinVerified = hasPin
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

	reqURL := fmt.Sprintf("https://%s/v1/payload?bytes=%d&chunk=%d", p.cfg.Addr, p.cfg.TargetBytes, p.cfg.ChunkSize)
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(reqCtx, trace), http.MethodGet, reqURL, nil)
	if err != nil {
		return probe.Result{}, fmt.Errorf("build payload request: %w", err)
	}
	req.Header.Set(agent.HeaderTokenName, p.cfg.Token)
	req.Header.Set("User-Agent", "pathprobe/0.2")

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
	det.TLSVersion = tlsVersion
	det.ALPN = alpn
	det.PinVerified = pinVerified
	fbTime := firstByte
	traceMu.Unlock()

	if doErr == nil && connectTimedOut.Load() {
		_ = resp.Body.Close()
		doErr = context.DeadlineExceeded
	}

	if doErr != nil {
		if ctx.Err() != nil {
			return probe.Result{}, ctx.Err()
		}
		det.TotalMs = time.Since(start).Milliseconds()
		det.Error = doErr.Error()
		switch {
		case errors.Is(doErr, ErrPinMismatch):
			det.Outcome = OutcomePinFailed
			det.PinVerified = false
		case connectTimedOut.Load():
			det.Outcome = OutcomeConnectFailed
			det.Error = fmt.Sprintf("connect timeout after %s", p.cfg.ConnectTimeout)
		case isResetError(doErr):
			det.Outcome = OutcomeReset
		default:
			det.Outcome = OutcomeConnectFailed
		}
		return p.buildResult(det, time.Since(start)), nil
	}
	defer resp.Body.Close()

	det.HTTPStatus = resp.StatusCode
	if !fbTime.IsZero() {
		det.TTFBMs = fbTime.Sub(start).Milliseconds()
	}

	if resp.StatusCode == http.StatusUnauthorized {
		det.Outcome = OutcomeAuthFailed
		det.Error = "agent rejected token (HTTP 401)"
		det.TotalMs = time.Since(start).Milliseconds()
		return p.buildResult(det, time.Since(start)), nil
	}
	if resp.StatusCode != http.StatusOK {
		det.Outcome = OutcomeHTTPFailed
		det.Error = fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)
		det.TotalMs = time.Since(start).Milliseconds()
		return p.buildResult(det, time.Since(start)), nil
	}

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
		rem := p.cfg.TargetBytes - totalRead
		slice := buf
		if rem < len(slice) {
			slice = buf[:rem]
		}
		n, readErr := resp.Body.Read(slice)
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
				return probe.Result{}, ctx.Err()
			}
			det.BytesRead = totalRead
			det.TotalMs = time.Since(start).Milliseconds()
			switch {
			case chunkTimedOut.Load():
				det.Outcome = OutcomeStalled
				det.Error = fmt.Sprintf("stream stalled after %d bytes (no data for %s)", totalRead, p.cfg.ChunkTimeout)
			case isResetError(readErr):
				det.Outcome = OutcomeReset
				det.Error = readErr.Error()
			default:
				det.Outcome = OutcomeReadError
				det.Error = readErr.Error()
			}
			det.CutoffZone = classifyCutoffZone(totalRead)
			fillSpeeds(&det, speedOrigin, at16K, time.Now(), bytesAt16K, totalRead, crossed16KB)
			return p.buildResult(det, time.Since(start)), nil
		}
	}

	now := time.Now()
	det.BytesRead = totalRead
	det.TotalMs = now.Sub(start).Milliseconds()
	fillSpeeds(&det, speedOrigin, at16K, now, bytesAt16K, totalRead, crossed16KB)

	if totalRead >= p.cfg.TargetBytes {
		det.Outcome = OutcomeOK
	} else {
		det.Outcome = OutcomeShortBody
		det.CutoffZone = classifyCutoffZone(totalRead)
		det.Error = fmt.Sprintf("received only %d of %d bytes", totalRead, p.cfg.TargetBytes)
	}
	return p.buildResult(det, now.Sub(start)), nil
}

func (p *Probe) buildResult(det Details, dur time.Duration) probe.Result {
	status := probe.StatusOK
	summary := fmt.Sprintf("transferred %dKB over %s cleanly (TTFB %dms, avg %.0f KB/s)",
		det.BytesRead/1024, nonEmpty(det.TLSVersion, "TLS"), det.TTFBMs, det.AvgSpeedKBps)
	var recs []string

	switch det.Outcome {
	case OutcomeOK:
		if det.First16KSpeedKBps > 0 && det.After16KSpeedKBps > 0 && det.First16KSpeedKBps > det.After16KSpeedKBps*5 && det.After16KSpeedKBps < 100 {
			status = probe.StatusWarn
			summary = fmt.Sprintf("transferred %dKB, but speed dropped sharply after 16KB (%.0f -> %.0f KB/s)",
				det.BytesRead/1024, det.First16KSpeedKBps, det.After16KSpeedKBps)
			recs = append(recs, "Significant post-16KB TCP throughput drop detected; verify whether the VPS IP/ASN is being throttled.")
		}
	case OutcomeStalled, OutcomeReset:
		status = probe.StatusFail
		if det.CutoffZone != "" {
			summary = fmt.Sprintf("TLS/TCP stream %s at %dKB (%s cutoff zone)", det.Outcome, det.BytesRead/1024, det.CutoffZone)
			recs = append(recs,
				"Direct TLS/TCP to this VPS IP is interrupted in the middlebox cutoff zone; use Reality with a clean SNI, split HTTP (XHTTP), or a different VPS ASN.",
			)
		} else {
			summary = fmt.Sprintf("TLS/TCP stream %s after %d bytes", det.Outcome, det.BytesRead)
		}
	case OutcomeAuthFailed:
		status = probe.StatusFail
		summary = "agent authentication failed (invalid --token)"
	case OutcomePinFailed:
		status = probe.StatusFail
		summary = "agent TLS certificate fingerprint mismatch (check --pin)"
	case OutcomeShortBody:
		if det.CutoffZone != "" {
			status = probe.StatusFail
			summary = fmt.Sprintf("TLS/TCP stream closed early (EOF) at %dKB (%s cutoff zone)", det.BytesRead/1024, det.CutoffZone)
			recs = append(recs,
				"Direct TLS/TCP to this VPS IP terminated prematurely in the middlebox cutoff zone; use Reality with a clean SNI, split HTTP (XHTTP), or a different VPS ASN.",
			)
		} else {
			status = probe.StatusWarn
			summary = fmt.Sprintf("stream ended early at %d/%d bytes", det.BytesRead, det.TargetBytes)
		}
	default:
		status = probe.StatusFail
		summary = fmt.Sprintf("TLS/TCP payload test failed (%s): %s", det.Outcome, det.Error)
		recs = append(recs, "Verify that the agent TCP port is reachable and not blocked by the VPS firewall.")
	}

	return probe.Result{
		Name:       p.Name(),
		Status:     status,
		Summary:    summary,
		Duration:   dur,
		DurationMs: dur.Milliseconds(),
		Metrics: map[string]any{
			"bytes_read":   det.BytesRead,
			"target_bytes": det.TargetBytes,
			"ttfb_ms":      det.TTFBMs,
			"avg_kbps":     det.AvgSpeedKBps,
			"cutoff_zone":  det.CutoffZone,
			"outcome":      string(det.Outcome),
		},
		Details:         det,
		Recommendations: recs,
	}
}

func buildAgentTLSConfig(certPin string) (*tls.Config, error) {
	// Ephemeral agent uses a self-signed certificate; we disable CA verification
	// and optionally enforce exact SHA-256 leaf pinning via VerifyPeerCertificate.
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"h2", "http/1.1"},
	}

	pin := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(certPin, ":", "")))
	if pin == "" {
		return cfg, nil
	}
	expectedBytes, err := hex.DecodeString(pin)
	if err != nil || len(expectedBytes) != sha256.Size {
		return nil, fmt.Errorf("invalid --pin SHA-256 hex digest %q (expected 64 hex chars)", certPin)
	}

	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return ErrPinMismatch
		}
		sum := sha256.Sum256(rawCerts[0])
		if subtle.ConstantTimeCompare(sum[:], expectedBytes) != 1 {
			return ErrPinMismatch
		}
		return nil
	}
	return cfg, nil
}

func classifyCutoffZone(bytesRead int) string {
	switch {
	case bytesRead >= cutoff16Low && bytesRead <= cutoff16High:
		return "16-32KB"
	case bytesRead >= cutoff64Low && bytesRead <= cutoff64High:
		return "64KB"
	default:
		return ""
	}
}

func fillSpeeds(det *Details, origin, at16K, end time.Time, bytesAt16K, totalRead int, crossed16KB bool) {
	if totalDur := end.Sub(origin).Seconds(); totalDur > 0 && totalRead > 0 {
		det.AvgSpeedKBps = round1((float64(totalRead) / 1024.0) / totalDur)
	}
	if crossed16KB {
		if d1 := at16K.Sub(origin).Seconds(); d1 > 0 {
			det.First16KSpeedKBps = round1((float64(bytesAt16K) / 1024.0) / d1)
		}
		if totalRead > bytesAt16K {
			if d2 := end.Sub(at16K).Seconds(); d2 > 0 {
				det.After16KSpeedKBps = round1((float64(totalRead-bytesAt16K) / 1024.0) / d2)
			}
		}
	}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func nonEmpty(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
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

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return ""
	}
}
