package sni

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

type testPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	pool   *x509.CertPool
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PathProbe Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate CA: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return &testPKI{caCert: caCert, caKey: caKey, pool: pool}
}

func (p *testPKI) issueLeaf(t *testing.T, dnsNames []string, validDays int) tls.Certificate {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey leaf: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leafTmpl, p.caCert, &leafKey.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  leafKey,
	}
}

func hostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatalf("Atoi(%q): %v", pStr, err)
	}
	return h, p
}

func TestParseTargetsCIDRIPv6PathsAndDedup(t *testing.T) {
	targets, err := ParseTargets([]string{
		"192.0.2.0/30",
		"192.0.2.1",
		"https://Example.COM/some/path",
		"example.com/another/path",
		"example.com:8443",
		"[2001:db8::1]",
		"https://[2001:db8::1]/test",
		"[2001:db8::1]:8443",
	}, 443, 100)
	if err != nil {
		t.Fatalf("ParseTargets() error: %v", err)
	}
	// 192.0.2.1, 192.0.2.2, example.com:443, example.com:8443, 2001:db8::1:443, 2001:db8::1:8443 = 6
	if len(targets) != 6 {
		t.Fatalf("len(targets) = %d, want 6 (%+v)", len(targets), targets)
	}

	var foundV6 bool
	for _, tgt := range targets {
		if tgt.DialHost == "2001:db8::1" && tgt.Port == 443 && tgt.IsIP && tgt.SNI == "" {
			foundV6 = true
		}
	}
	if !foundV6 {
		t.Fatalf("expected parsed IPv6 target 2001:db8::1:443, got %+v", targets)
	}

	for _, bad := range []string{"10.0.0.0/8", "1.2.3.4/99", "example.com:80:80", "[not-an-ip]"} {
		if _, err := ParseTargets([]string{bad}, 443, 256); err == nil {
			t.Fatalf("expected error for bad target %q", bad)
		}
	}
}

func TestLoadTargetsFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.txt")
	content := "# comment\n\nexample.com # inline comment\n192.0.2.1\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	lines, err := LoadTargetsFromFile(path)
	if err != nil {
		t.Fatalf("LoadTargetsFromFile: %v", err)
	}
	if len(lines) != 2 || lines[0] != "example.com" || lines[1] != "192.0.2.1" {
		t.Fatalf("unexpected lines: %v", lines)
	}
}

func TestScannerIPDiscoveryTLS13H2AndPayload(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.issueLeaf(t, []string{"*.wildcard.test", "good.example.test"}, 60)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("X"), 48*1024))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srv.StartTLS()
	defer srv.Close()

	ip, port := hostPort(t, srv.Listener.Addr().String())
	scanner := NewScanner(Config{
		Concurrency:     4,
		Timeout:         3 * time.Second,
		ChunkTimeout:    2 * time.Second,
		MinPayloadBytes: 32 * 1024,
		RootCAs:         pki.pool,
	})

	summary, err := scanner.Scan(context.Background(), []Target{
		{DialHost: ip, Port: port, IsIP: true},
	})
	if err != nil {
		t.Fatalf("Scan() unexpected error: %v", err)
	}
	if summary.Scanned != 1 || summary.Suitable != 1 {
		t.Fatalf("summary = %+v, want scanned=1 suitable=1", summary)
	}

	cand := summary.Candidates[0]
	if cand.SNI != "good.example.test" || !cand.DiscoveredFromIP {
		t.Fatalf("unexpected SNI discovery: %+v", cand)
	}
	if cand.TLSVersion != "TLS 1.3" || cand.ALPN != "h2" {
		t.Fatalf("TLS=%q ALPN=%q, want TLS 1.3 + h2", cand.TLSVersion, cand.ALPN)
	}
	if cand.PayloadStatus != PayloadOK || cand.PayloadBytes < 32*1024 {
		t.Fatalf("payload=%q bytes=%d, want ok >= 32KB", cand.PayloadStatus, cand.PayloadBytes)
	}
	if cand.Score < 90 {
		t.Fatalf("Score = %d, want >= 90", cand.Score)
	}
}

func TestScannerDetectsHTTP2StreamResetAndStallWithErrorPreserved(t *testing.T) {
	pki := newTestPKI(t)

	// Server 1: TLS 1.2 only
	cert12 := pki.issueLeaf(t, []string{"old-tls.test"}, 60)
	srv12 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("A"), 40*1024))
	}))
	srv12.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert12},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}
	srv12.StartTLS()
	defer srv12.Close()

	// Server 2: TLS 1.3 + H2 but stalls at 16KB
	release := make(chan struct{})
	defer close(release)
	certStall := pki.issueLeaf(t, []string{"stall.test"}, 60)
	srvStall := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "65536")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("S"), 16*1024))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	srvStall.EnableHTTP2 = true
	srvStall.TLS = &tls.Config{
		Certificates: []tls.Certificate{certStall},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srvStall.StartTLS()
	defer srvStall.Close()

	// Server 3: TLS 1.3 + H2 aborts stream after 16KB (triggers HTTP/2 RST_STREAM)
	certReset := pki.issueLeaf(t, []string{"reset.test"}, 60)
	srvReset := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "65536")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("R"), 16*1024))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		panic(http.ErrAbortHandler)
	}))
	srvReset.EnableHTTP2 = true
	srvReset.TLS = &tls.Config{
		Certificates: []tls.Certificate{certReset},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srvReset.StartTLS()
	defer srvReset.Close()

	ip12, port12 := hostPort(t, srv12.Listener.Addr().String())
	ipStall, portStall := hostPort(t, srvStall.Listener.Addr().String())
	ipReset, portReset := hostPort(t, srvReset.Listener.Addr().String())

	scanner := NewScanner(Config{
		Concurrency:     3,
		Timeout:         2 * time.Second,
		ChunkTimeout:    250 * time.Millisecond,
		MinPayloadBytes: 32 * 1024,
		RootCAs:         pki.pool,
	})

	summary, err := scanner.Scan(context.Background(), []Target{
		{DialHost: ip12, Port: port12, SNI: "old-tls.test"},
		{DialHost: ipStall, Port: portStall, SNI: "stall.test"},
		{DialHost: ipReset, Port: portReset, SNI: "reset.test"},
	})
	if err != nil {
		t.Fatalf("Scan() unexpected error: %v", err)
	}
	if summary.Suitable != 0 {
		t.Fatalf("Suitable = %d, want 0 (%+v)", summary.Suitable, summary.Candidates)
	}

	bySNI := make(map[string]Candidate)
	for _, c := range summary.Candidates {
		bySNI[c.SNI] = c
	}

	if bySNI["old-tls.test"].TLSVersion != "TLS 1.2" {
		t.Fatalf("expected TLS 1.2 rejection, got %+v", bySNI["old-tls.test"])
	}
	if c := bySNI["stall.test"]; !c.Cutoff16K || c.PayloadStatus != PayloadStalled || c.Error == "" {
		t.Fatalf("expected 16KB stall with preserved error, got %+v", c)
	}
	if c := bySNI["reset.test"]; !c.Cutoff16K || c.PayloadStatus != PayloadReset || c.Error == "" {
		t.Fatalf("expected HTTP/2 RST_STREAM 16KB reset with preserved error, got %+v", c)
	}
}

func TestScannerSameHostRedirectFollowsAndPropagatesCutoff(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.issueLeaf(t, []string{"redir.test"}, 60)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/landing", http.StatusFound)
			return
		}
		// Abort after 16KB on the redirect target; must NOT be hidden as PayloadSmall.
		w.Header().Set("Content-Length", "65536")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("Z"), 16*1024))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		panic(http.ErrAbortHandler)
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srv.StartTLS()
	defer srv.Close()

	ip, port := hostPort(t, srv.Listener.Addr().String())
	scanner := NewScanner(Config{
		Concurrency:     1,
		Timeout:         2 * time.Second,
		ChunkTimeout:    500 * time.Millisecond,
		MinPayloadBytes: 32 * 1024,
		RootCAs:         pki.pool,
	})

	summary, err := scanner.Scan(context.Background(), []Target{
		{DialHost: ip, Port: port, SNI: "redir.test"},
	})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	cand := summary.Candidates[0]
	if cand.Suitable || !cand.Cutoff16K || cand.PayloadStatus != PayloadReset {
		t.Fatalf("redirect target cutoff was not propagated: %+v", cand)
	}
}

func TestScannerSameHostRedirectTo5xxRejected(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.issueLeaf(t, []string{"redir503.test"}, 60)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/broken", http.StatusFound)
			return
		}
		http.Error(w, "upstream down", http.StatusServiceUnavailable)
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srv.StartTLS()
	defer srv.Close()

	ip, port := hostPort(t, srv.Listener.Addr().String())
	scanner := NewScanner(Config{
		Concurrency:     1,
		Timeout:         2 * time.Second,
		ChunkTimeout:    500 * time.Millisecond,
		MinPayloadBytes: 32 * 1024,
		RootCAs:         pki.pool,
	})

	summary, err := scanner.Scan(context.Background(), []Target{
		{DialHost: ip, Port: port, SNI: "redir503.test"},
	})
	if err != nil {
		t.Fatalf("Scan() error: %v", err)
	}
	cand := summary.Candidates[0]
	if cand.Suitable || cand.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("expected 302->503 redirect to be rejected, got %+v", cand)
	}
}

func TestAnalyzeRedirectPortAndHostChecks(t *testing.T) {
	_, sameBrand, exact := analyzeRedirect("https://example.com:8443/", "/en", "example.com", 8443)
	if !sameBrand || !exact {
		t.Fatalf("expected exact same-host redirect, got sameBrand=%v exact=%v", sameBrand, exact)
	}

	_, sameBrand, exact = analyzeRedirect("https://example.com:8443/", "https://example.com/en", "example.com", 8443)
	if sameBrand || exact {
		t.Fatalf("expected port mismatch redirect to be cross-host, got sameBrand=%v exact=%v", sameBrand, exact)
	}

	_, sameBrand, exact = analyzeRedirect("https://example.com/", "https://www.example.com/", "example.com", 443)
	if !sameBrand || exact {
		t.Fatalf("expected apex->www to be sameBrand=true exact=false, got sameBrand=%v exact=%v", sameBrand, exact)
	}
}

func TestEvaluateRejects5xxAndSortIsDeterministic(t *testing.T) {
	c502 := Candidate{
		SNI: "bad.test", TLSVersion: "TLS 1.3", ALPN: "h2",
		CertValid: true, CertDaysLeft: 60, HTTPStatus: 502, PayloadStatus: PayloadOK,
	}
	Evaluate(&c502)
	if c502.Suitable {
		t.Fatalf("HTTP 502 should not be suitable: %+v", c502)
	}

	cFast := Candidate{SNI: "a.test", Suitable: true, Score: 90, TotalRTTMs: 20}
	cSlow := Candidate{SNI: "b.test", Suitable: true, Score: 90, TotalRTTMs: 80}
	cFail := Candidate{SNI: "c.test", Suitable: false, Score: 0, TotalRTTMs: 10}
	list := []Candidate{cFail, cSlow, cFast}
	SortCandidates(list)
	if list[0].SNI != "a.test" || list[1].SNI != "b.test" || list[2].SNI != "c.test" {
		t.Fatalf("unexpected sort order: %+v", list)
	}

	if got := classifyFetchError(errors.New("stream error: stream ID 1; INTERNAL_ERROR"), false); got != PayloadReset {
		t.Fatalf("classifyFetchError(stream error) = %q, want reset", got)
	}
}

func TestPickBestSNIWildcardFallback(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.issueLeaf(t, []string{"*.edge.example.net"}, 30)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if got := pickBestSNI(leaf); got != "www.edge.example.net" {
		t.Fatalf("pickBestSNI() = %q, want %q", got, "www.edge.example.net")
	}
}

func TestScannerRespectsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	scanner := NewScanner(Config{})
	if _, err := scanner.Scan(ctx, []Target{{DialHost: "127.0.0.1", Port: 443, IsIP: true}}); err == nil {
		t.Fatal("expected context cancellation error")
	}
}
