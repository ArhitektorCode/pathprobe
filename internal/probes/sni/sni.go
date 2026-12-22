package sni

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	DefaultConcurrency     = 32
	DefaultTimeout         = 6 * time.Second
	DefaultChunkTimeout    = 3 * time.Second
	DefaultMinPayloadBytes = 32 * 1024
	DefaultPort            = 443

	cutoffLowBytes  = 8 * 1024
	cutoffHighBytes = 36 * 1024
)

// Config configures the SNI scanner.
type Config struct {
	Concurrency     int
	Timeout         time.Duration
	ChunkTimeout    time.Duration
	MinPayloadBytes int
	RootCAs         *x509.CertPool
}

// ScanSummary aggregates results across all scanned targets.
type ScanSummary struct {
	Scanned    int           `json:"scanned"`
	Suitable   int           `json:"suitable"`
	Duration   time.Duration `json:"-"`
	DurationMs int64         `json:"duration_ms"`
	Candidates []Candidate   `json:"candidates"`
}

// Scanner concurrently probes endpoints for Reality-compatible TLS 1.3 + H2 + payload suitability.
type Scanner struct {
	cfg Config
}

// NewScanner creates a configured SNI scanner.
func NewScanner(cfg Config) *Scanner {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = DefaultConcurrency
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.ChunkTimeout <= 0 {
		cfg.ChunkTimeout = DefaultChunkTimeout
	}
	if cfg.MinPayloadBytes <= 0 {
		cfg.MinPayloadBytes = DefaultMinPayloadBytes
	}
	return &Scanner{cfg: cfg}
}

// Scan evaluates all provided targets with bounded concurrency.
func (s *Scanner) Scan(ctx context.Context, targets []Target) (ScanSummary, error) {
	if err := ctx.Err(); err != nil {
		return ScanSummary{}, err
	}
	if len(targets) == 0 {
		return ScanSummary{}, fmt.Errorf("no targets to scan")
	}

	start := time.Now()
	workers := s.cfg.Concurrency
	if workers > len(targets) {
		workers = len(targets)
	}

	type job struct {
		idx    int
		target Target
	}

	jobs := make(chan job)
	results := make([]Candidate, len(targets))

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				results[j.idx] = s.probeTarget(ctx, j.target)
			}
		}()
	}

	canceled := false
	for i, t := range targets {
		select {
		case <-ctx.Done():
			canceled = true
		case jobs <- job{idx: i, target: t}:
		}
		if canceled {
			break
		}
	}
	close(jobs)
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return ScanSummary{}, err
	}

	SortCandidates(results)
	suitable := 0
	for _, c := range results {
		if c.Suitable {
			suitable++
		}
	}

	dur := time.Since(start)
	return ScanSummary{
		Scanned:    len(results),
		Suitable:   suitable,
		Duration:   dur,
		DurationMs: dur.Milliseconds(),
		Candidates: results,
	}, nil
}

func (s *Scanner) probeTarget(ctx context.Context, target Target) Candidate {
	c := Candidate{
		DialHost:      target.DialHost,
		Port:          target.Port,
		SNI:           target.SNI,
		PayloadStatus: PayloadSkipped,
	}

	dialAddr := net.JoinHostPort(target.DialHost, strconv.Itoa(target.Port))

	// Step 1: For raw IP / CIDR targets, discover a concrete DNS SAN from the presented certificate first.
	if target.IsIP && target.SNI == "" {
		discovered, tlsVer, err := s.discoverSNI(ctx, dialAddr)
		if err != nil {
			c.TLSVersion = tlsVer
			c.Error = err.Error()
			return c
		}
		c.SNI = discovered
		c.DiscoveredFromIP = true
	}

	// Step 2: Run full verified TLS 1.3 + ALPN + HTTP payload probe pinned to dialAddr.
	s.verifyAndFetch(ctx, dialAddr, &c)
	Evaluate(&c)
	return c
}

func (s *Scanner) discoverSNI(ctx context.Context, dialAddr string) (string, string, error) {
	discCtx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: s.cfg.Timeout}
	rawConn, err := dialer.DialContext(discCtx, "tcp", dialAddr)
	if err != nil {
		return "", "", fmt.Errorf("tcp dial: %w", err)
	}
	defer rawConn.Close()

	// Verification is intentionally skipped only during SAN discovery; step 2 verifies the chain strictly.
	tlsConn := tls.Client(rawConn, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(discCtx); err != nil {
		return "", "", fmt.Errorf("tls discovery: %w", err)
	}

	state := tlsConn.ConnectionState()
	tlsVer := tlsVersionName(state.Version)
	if state.Version != tls.VersionTLS13 {
		return "", tlsVer, fmt.Errorf("server negotiated %s (TLS 1.3 required)", tlsVer)
	}
	if len(state.PeerCertificates) == 0 {
		return "", tlsVer, errors.New("server presented no TLS certificate")
	}

	discovered := pickBestSNI(state.PeerCertificates[0])
	if discovered == "" {
		return "", tlsVer, errors.New("no usable DNS SAN found in certificate")
	}
	return discovered, tlsVer, nil
}

func (s *Scanner) verifyAndFetch(ctx context.Context, dialAddr string, c *Candidate) {
	tlsCfg := &tls.Config{
		ServerName: c.SNI,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		RootCAs:    s.cfg.RootCAs,
	}

	dialer := &net.Dialer{Timeout: s.cfg.Timeout}
	// Pin TCP dialing to dialAddr so /24 scans verify the exact target IP rather than a different CDN edge.
	transport := &http.Transport{
		DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dCtx, network, dialAddr)
		},
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   s.cfg.Timeout,
		ResponseHeaderTimeout: s.cfg.Timeout,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	targetURL := fmt.Sprintf("https://%s/", net.JoinHostPort(c.SNI, strconv.Itoa(c.Port)))
	if c.Port == 443 {
		targetURL = fmt.Sprintf("https://%s/", c.SNI)
	}

	resp, meta, err := s.doSingleFetch(ctx, client, targetURL)
	c.TCPMs = meta.tcpMs
	c.TLSMs = meta.tlsMs
	c.TLSVersion = meta.tlsVersion
	c.ALPN = meta.alpn
	if meta.leafCert != nil {
		c.CertValid = true
		c.CertDaysLeft = int(time.Until(meta.leafCert.NotAfter).Hours() / 24)
		c.CertIssuer = meta.leafCert.Issuer.CommonName
		if c.CertIssuer == "" && len(meta.leafCert.Issuer.Organization) > 0 {
			c.CertIssuer = meta.leafCert.Issuer.Organization[0]
		}
		if len(meta.leafCert.DNSNames) > 0 {
			limit := len(meta.leafCert.DNSNames)
			if limit > 5 {
				limit = 5
			}
			c.CertSANs = append([]string(nil), meta.leafCert.DNSNames[:limit]...)
		}
	}

	if err != nil {
		c.Error = err.Error()
		if meta.tlsVerified {
			c.PayloadStatus = classifyFetchError(err, meta.chunkTimedOut)
		}
		return
	}

	c.HTTPStatus = resp.statusCode
	c.PayloadBytes = resp.bytesRead
	c.PayloadStatus = resp.payloadStatus
	c.Cutoff16K = resp.cutoff16K
	if resp.readErr != nil {
		c.Error = resp.readErr.Error()
	}

	if resp.statusCode >= 300 && resp.statusCode < 400 && resp.location != "" && resp.readErr == nil {
		c.RedirectLocation = resp.location
		resolved, sameBrand, exactPinned := analyzeRedirect(targetURL, resp.location, c.SNI, c.Port)
		c.CrossHostRedirect = !sameBrand

		// Follow one redirect only when host and port match the pinned TLS ServerName exactly.
		if exactPinned && c.PayloadBytes < s.cfg.MinPayloadBytes && c.TLSVersion == "TLS 1.3" {
			followResp, followMeta, followErr := s.doSingleFetch(ctx, client, resolved)
			if followErr != nil {
				c.Error = followErr.Error()
				c.PayloadStatus = classifyFetchError(followErr, followMeta.chunkTimedOut)
				return
			}
			if followResp.statusCode >= 500 {
				c.HTTPStatus = followResp.statusCode
			}
			if followResp.readErr != nil || followResp.cutoff16K ||
				followResp.payloadStatus == PayloadStalled ||
				followResp.payloadStatus == PayloadReset ||
				followResp.payloadStatus == PayloadError {
				c.PayloadBytes = followResp.bytesRead
				c.PayloadStatus = followResp.payloadStatus
				c.Cutoff16K = followResp.cutoff16K
				if followResp.readErr != nil {
					c.Error = followResp.readErr.Error()
				}
				return
			}
			if followResp.bytesRead > c.PayloadBytes {
				c.PayloadBytes = followResp.bytesRead
				c.PayloadStatus = followResp.payloadStatus
			}
		}
	}
}

type fetchMeta struct {
	tcpMs         int64
	tlsMs         int64
	tlsVersion    string
	alpn          string
	tlsVerified   bool
	leafCert      *x509.Certificate
	chunkTimedOut bool
}

type fetchResult struct {
	statusCode    int
	location      string
	bytesRead     int
	payloadStatus PayloadStatus
	cutoff16K     bool
	readErr       error
}

func (s *Scanner) doSingleFetch(ctx context.Context, client *http.Client, targetURL string) (fetchResult, fetchMeta, error) {
	var (
		mu   sync.Mutex
		meta fetchMeta
	)

	snapshotMeta := func() fetchMeta {
		mu.Lock()
		defer mu.Unlock()
		return meta
	}

	reqCtx, cancelReq := context.WithCancelCause(ctx)
	defer cancelReq(nil)

	connectStarts := make(map[string]time.Time, 2)
	var (
		tlsStart        time.Time
		connectTimedOut atomic.Bool
		chunkTimedOut   atomic.Bool
	)

	trace := &httptrace.ClientTrace{
		ConnectStart: func(_, addr string) {
			mu.Lock()
			connectStarts[addr] = time.Now()
			mu.Unlock()
		},
		ConnectDone: func(_, addr string, err error) {
			mu.Lock()
			if err == nil {
				if started, ok := connectStarts[addr]; ok {
					meta.tcpMs = time.Since(started).Milliseconds()
				}
			}
			mu.Unlock()
		},
		TLSHandshakeStart: func() {
			mu.Lock()
			tlsStart = time.Now()
			mu.Unlock()
		},
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			mu.Lock()
			if !tlsStart.IsZero() {
				meta.tlsMs = time.Since(tlsStart).Milliseconds()
			}
			if err == nil {
				meta.tlsVerified = true
				meta.tlsVersion = tlsVersionName(state.Version)
				meta.alpn = state.NegotiatedProtocol
				if len(state.PeerCertificates) > 0 {
					meta.leafCert = state.PeerCertificates[0]
				}
			}
			mu.Unlock()
		},
	}

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(reqCtx, trace), http.MethodGet, targetURL, nil)
	if err != nil {
		return fetchResult{}, snapshotMeta(), err
	}
	req.Header.Set("User-Agent", "pathprobe/0.1")

	var (
		phaseMu   sync.Mutex
		inConnect = true
	)
	connectTimer := time.AfterFunc(s.cfg.Timeout, func() {
		phaseMu.Lock()
		if inConnect {
			connectTimedOut.Store(true)
			cancelReq(context.DeadlineExceeded)
		}
		phaseMu.Unlock()
	})

	resp, err := client.Do(req)

	phaseMu.Lock()
	inConnect = false
	phaseMu.Unlock()
	connectTimer.Stop()

	if err == nil && connectTimedOut.Load() {
		_ = resp.Body.Close()
		err = fmt.Errorf("connect timeout after %s", s.cfg.Timeout)
	}
	if err != nil {
		if connectTimedOut.Load() {
			err = fmt.Errorf("connect timeout after %s", s.cfg.Timeout)
		}
		return fetchResult{}, snapshotMeta(), err
	}
	defer resp.Body.Close()

	res := fetchResult{
		statusCode: resp.StatusCode,
		location:   resp.Header.Get("Location"),
	}

	curMeta := snapshotMeta()
	// Skip payload download when the server did not negotiate TLS 1.3.
	if curMeta.tlsVersion != "TLS 1.3" {
		res.payloadStatus = PayloadSkipped
		return res, curMeta, nil
	}

	chunkTimer := time.AfterFunc(s.cfg.ChunkTimeout, func() {
		chunkTimedOut.Store(true)
		cancelReq(context.DeadlineExceeded)
	})
	defer chunkTimer.Stop()

	buf := make([]byte, 4096)
	totalRead := 0
	for totalRead < s.cfg.MinPayloadBytes {
		rem := s.cfg.MinPayloadBytes - totalRead
		slice := buf
		if rem < len(slice) {
			slice = buf[:rem]
		}
		n, readErr := resp.Body.Read(slice)
		if n > 0 {
			chunkTimer.Reset(s.cfg.ChunkTimeout)
			totalRead += n
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			curMeta.chunkTimedOut = chunkTimedOut.Load()
			res.bytesRead = totalRead
			if curMeta.chunkTimedOut {
				res.readErr = fmt.Errorf("stream stalled after %d bytes (no data for %s)", totalRead, s.cfg.ChunkTimeout)
			} else {
				res.readErr = readErr
			}
			res.payloadStatus = classifyFetchError(readErr, curMeta.chunkTimedOut)
			if totalRead >= cutoffLowBytes && totalRead <= cutoffHighBytes &&
				(res.payloadStatus == PayloadStalled || res.payloadStatus == PayloadReset) {
				res.cutoff16K = true
			}
			return res, curMeta, nil
		}
	}

	res.bytesRead = totalRead
	if totalRead >= s.cfg.MinPayloadBytes {
		res.payloadStatus = PayloadOK
	} else {
		res.payloadStatus = PayloadSmall
	}
	return res, curMeta, nil
}

// pickBestSNI selects the cleanest hostname from a leaf certificate that verifies cleanly.
func pickBestSNI(leaf *x509.Certificate) string {
	var exactCandidates []string
	var wildcardCandidates []string

	for _, name := range leaf.DNSNames {
		name = strings.TrimSpace(strings.ToLower(strings.TrimSuffix(name, ".")))
		if name == "" || !strings.Contains(name, ".") {
			continue
		}
		if strings.HasPrefix(name, "*.") {
			base := strings.TrimPrefix(name, "*.")
			if strings.Contains(base, ".") {
				wildcardCandidates = append(wildcardCandidates, "www."+base)
			}
			continue
		}
		exactCandidates = append(exactCandidates, name)
	}

	for _, cand := range exactCandidates {
		if leaf.VerifyHostname(cand) == nil {
			return cand
		}
	}
	for _, cand := range wildcardCandidates {
		if leaf.VerifyHostname(cand) == nil {
			return cand
		}
	}

	cn := strings.TrimSpace(strings.ToLower(leaf.Subject.CommonName))
	if strings.HasPrefix(cn, "*.") {
		cn = "www." + strings.TrimPrefix(cn, "*.")
	}
	if strings.Contains(cn, ".") && leaf.VerifyHostname(cn) == nil {
		return cn
	}
	return ""
}

// analyzeRedirect reports whether location stays within the same brand (apex <-> www)
// and whether it matches the exact pinned host and port for safe same-connection following.
func analyzeRedirect(baseURL, location, origSNI string, origPort int) (resolvedURL string, sameBrand bool, exactPinned bool) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return "", false, false
	}
	loc, err := url.Parse(location)
	if err != nil {
		return "", false, false
	}
	resolved := base.ResolveReference(loc)
	if !strings.EqualFold(resolved.Scheme, "https") {
		return resolved.String(), false, false
	}

	targetPort := 443
	if pStr := resolved.Port(); pStr != "" {
		pNum, err := strconv.Atoi(pStr)
		if err != nil {
			return resolved.String(), false, false
		}
		targetPort = pNum
	}

	targetHost := strings.ToLower(resolved.Hostname())
	orig := strings.ToLower(origSNI)

	if targetHost == orig && targetPort == origPort {
		return resolved.String(), true, true
	}
	if targetPort == origPort && (targetHost == "www."+orig || "www."+targetHost == orig) {
		return resolved.String(), true, false
	}
	return resolved.String(), false, false
}

func classifyFetchError(err error, chunkTimedOut bool) PayloadStatus {
	if chunkTimedOut {
		return PayloadStalled
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.ErrUnexpectedEOF) {
		return PayloadReset
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "forcibly closed") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "rst_stream") ||
		strings.Contains(msg, "stream error") ||
		strings.Contains(msg, "unexpected eof") {
		return PayloadReset
	}
	return PayloadError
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
