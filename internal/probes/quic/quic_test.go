package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/ArhitektorCode/pathprobe/internal/probe"
)

func generateLocalCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func startLocalH3Server(t *testing.T, handler http.Handler) (string, func()) {
	t.Helper()
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	cert := generateLocalCert(t)
	srv := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{cert},
		}),
		Handler: handler,
	}
	go func() {
		_ = srv.Serve(udpConn)
	}()
	cleanup := func() {
		_ = srv.Close()
		_ = udpConn.Close()
	}
	return fmt.Sprintf("https://%s", udpConn.LocalAddr().String()), cleanup
}

func TestQUICLocalHTTP3Success(t *testing.T) {
	baseURL, cleanup := startLocalH3Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello-quic-world"))
	}))
	defer cleanup()

	p := New(Config{
		Targets:   []Target{{Label: "local-h3", URL: baseURL + "/ping"}},
		Timeout:   3 * time.Second,
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusOK {
		t.Fatalf("Status = %q, want %q (summary=%s, details=%+v)", res.Status, probe.StatusOK, res.Summary, res.Details)
	}

	rep := res.Details.(Details).Targets[0]
	if rep.Outcome != OutcomeOK {
		t.Fatalf("Outcome = %q, want %q (err=%s)", rep.Outcome, OutcomeOK, rep.Error)
	}
	if rep.BytesRead != int64(len("hello-quic-world")) {
		t.Fatalf("BytesRead = %d, want %d", rep.BytesRead, len("hello-quic-world"))
	}
	if rep.HTTPStatus != http.StatusOK {
		t.Fatalf("HTTPStatus = %d, want 200", rep.HTTPStatus)
	}
}

func TestQUICDetectsStreamFailureAfterHandshake(t *testing.T) {
	release := make(chan struct{})
	defer close(release)

	baseURL, cleanup := startLocalH3Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Handshake succeeds, but response stalls until client timeout expires.
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer cleanup()

	p := New(Config{
		Targets:   []Target{{Label: "stall-h3", URL: baseURL + "/stall"}},
		Timeout:   400 * time.Millisecond,
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want %q", res.Status, probe.StatusFail)
	}
	rep := res.Details.(Details).Targets[0]
	if rep.Outcome != OutcomeStreamFailed {
		t.Fatalf("Outcome = %q, want %q (err=%s)", rep.Outcome, OutcomeStreamFailed, rep.Error)
	}
	if res.Metrics["stream_failed"] != 1 || res.Metrics["handshake_failed"] != 0 {
		t.Fatalf("unexpected metrics: %+v", res.Metrics)
	}
}

func TestQUICHTTPFailureIsSeparatedFromStreamFailureAndPartialWarns(t *testing.T) {
	okURL, cleanupOK := startLocalH3Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer cleanupOK()

	errURL, cleanupErr := startLocalH3Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream error", http.StatusServiceUnavailable)
	}))
	defer cleanupErr()

	p := New(Config{
		Targets: []Target{
			{Label: "ok-h3", URL: okURL + "/ok"},
			{Label: "503-h3", URL: errURL + "/fail"},
		},
		Timeout:   3 * time.Second,
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusWarn {
		t.Fatalf("Status = %q, want %q", res.Status, probe.StatusWarn)
	}
	if res.Metrics["http_failed"] != 1 || res.Metrics["stream_failed"] != 0 {
		t.Fatalf("unexpected metrics: %+v", res.Metrics)
	}
	if got := res.Details.(Details).Targets[1].Outcome; got != OutcomeHTTPFailed {
		t.Fatalf("Outcome = %q, want %q", got, OutcomeHTTPFailed)
	}
}

func TestQUICDetectsBlockedUDPHandshakeTimeout(t *testing.T) {
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer udpConn.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := udpConn.ReadFrom(buf); err != nil {
				return
			}
		}
	}()

	targetURL := fmt.Sprintf("https://%s/", udpConn.LocalAddr().String())
	p := New(Config{
		Targets:   []Target{{Label: "blackhole-udp", URL: targetURL}},
		Timeout:   400 * time.Millisecond,
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want %q", res.Status, probe.StatusFail)
	}
	rep := res.Details.(Details).Targets[0]
	if rep.Outcome != OutcomeHandshakeFailed {
		t.Fatalf("Outcome = %q, want %q", rep.Outcome, OutcomeHandshakeFailed)
	}
	if rep.TotalMs < 200 {
		t.Fatalf("TotalMs = %d, want >= 200ms after handshake timeout", rep.TotalMs)
	}
}

func TestQUICRejectsInvalidSchemeAndCancellation(t *testing.T) {
	bad := New(Config{
		Targets: []Target{{Label: "http", URL: "http://127.0.0.1:80/"}},
	})
	if _, err := bad.Run(context.Background()); err == nil {
		t.Fatal("expected error for http:// QUIC target")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceled := New(Config{
		Targets: []Target{{Label: "canceled", URL: "https://127.0.0.1:443/"}},
	})
	if _, err := canceled.Run(ctx); err == nil {
		t.Fatal("expected context cancellation error")
	}
}
