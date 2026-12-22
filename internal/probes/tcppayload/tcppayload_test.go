package tcppayload

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ArhitektorCode/pathprobe/internal/agent"
	"github.com/ArhitektorCode/pathprobe/internal/probe"
)

func TestTCPPayloadCleanTransferWithPinAndBadAuth(t *testing.T) {
	srv, err := agent.NewServer(agent.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Token:      "secret-123",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// 1. Clean 256KB transfer with valid SHA-256 cert pin.
	p := New(Config{
		Addr:           srv.Addr(),
		Token:          srv.Token(),
		CertPin:        srv.CertFingerprint(),
		TargetBytes:    256 * 1024,
		ConnectTimeout: 3 * time.Second,
		ChunkTimeout:   2 * time.Second,
	})
	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if res.Status != probe.StatusOK {
		t.Fatalf("Status = %q, want ok (summary=%s)", res.Status, res.Summary)
	}
	det := res.Details.(Details)
	if det.BytesRead != 256*1024 || !det.PinVerified {
		t.Fatalf("unexpected details: %+v", det)
	}

	// 2. Wrong pin must fail cleanly with OutcomePinFailed.
	badPin := New(Config{
		Addr:    srv.Addr(),
		Token:   srv.Token(),
		CertPin: strings.Repeat("a", 64),
	})
	pinRes, err := badPin.Run(context.Background())
	if err != nil {
		t.Fatalf("badPin Run() error: %v", err)
	}
	if pinRes.Status != probe.StatusFail || pinRes.Details.(Details).Outcome != OutcomePinFailed {
		t.Fatalf("expected OutcomePinFailed, got %+v", pinRes)
	}

	// 3. Wrong token must return OutcomeAuthFailed.
	badTok := New(Config{
		Addr:  srv.Addr(),
		Token: "wrong-token",
	})
	tokRes, err := badTok.Run(context.Background())
	if err != nil {
		t.Fatalf("badTok Run() error: %v", err)
	}
	if tokRes.Status != probe.StatusFail || tokRes.Details.(Details).Outcome != OutcomeAuthFailed {
		t.Fatalf("expected OutcomeAuthFailed, got %+v", tokRes)
	}

	// 4. CheckHealth decodes JSON and enforces token + pin sentinel errors.
	health, err := CheckHealth(context.Background(), srv.Addr(), srv.Token(), srv.CertFingerprint(), 2*time.Second)
	if err != nil {
		t.Fatalf("CheckHealth(valid) error: %v", err)
	}
	if health.Status != "ok" || health.UDPPort == 0 {
		t.Fatalf("unexpected decoded health response: %+v", health)
	}
	if _, err := CheckHealth(context.Background(), srv.Addr(), "wrong", srv.CertFingerprint(), 2*time.Second); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("CheckHealth(bad token) = %v, want ErrAuthFailed", err)
	}
	if _, err := CheckHealth(context.Background(), srv.Addr(), srv.Token(), strings.Repeat("b", 64), 2*time.Second); !errors.Is(err, ErrPinMismatch) {
		t.Fatalf("CheckHealth(bad pin) = %v, want ErrPinMismatch", err)
	}

	// 5. Connect failure must NOT report PinVerified=true even when CertPin is provided.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	unreach := New(Config{
		Addr:           closedAddr,
		Token:          srv.Token(),
		CertPin:        srv.CertFingerprint(),
		ConnectTimeout: 500 * time.Millisecond,
	})
	unreachRes, err := unreach.Run(context.Background())
	if err != nil {
		t.Fatalf("unreach Run() error: %v", err)
	}
	if unreachRes.Details.(Details).PinVerified {
		t.Fatal("PinVerified must remain false when TLS handshake did not succeed")
	}
}

func TestTCPPayloadDetects16KBCutoffAgainstStallingServer(t *testing.T) {
	release := make(chan struct{})
	defer close(release)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "262144")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("D"), 16*1024))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	p := New(Config{
		Addr:           addr,
		Token:          "tok",
		TargetBytes:    256 * 1024,
		ConnectTimeout: 2 * time.Second,
		ChunkTimeout:   250 * time.Millisecond,
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want fail", res.Status)
	}
	det := res.Details.(Details)
	if det.Outcome != OutcomeStalled || det.CutoffZone != "16-32KB" {
		t.Fatalf("expected stalled in 16-32KB zone, got %+v", det)
	}
}

func TestTCPPayloadDetectsFINCutoffAnd64KBCutoff(t *testing.T) {
	t.Run("premature EOF in 16-32KB zone fails with cutoff zone", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("F"), 20*1024))
		}))
		defer srv.Close()

		p := New(Config{
			Addr:           strings.TrimPrefix(srv.URL, "https://"),
			Token:          "tok",
			TargetBytes:    256 * 1024,
			ConnectTimeout: 2 * time.Second,
			ChunkTimeout:   time.Second,
		})
		res, err := p.Run(context.Background())
		if err != nil {
			t.Fatalf("Run() error: %v", err)
		}
		if res.Status != probe.StatusFail {
			t.Fatalf("Status = %q, want fail for 20KB FIN cutoff", res.Status)
		}
		det := res.Details.(Details)
		if det.Outcome != OutcomeShortBody || det.CutoffZone != "16-32KB" {
			t.Fatalf("expected OutcomeShortBody in 16-32KB zone, got %+v", det)
		}
	})

	t.Run("stall at 64KB detects 64KB cutoff zone", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "262144")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("S"), 64*1024))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		defer srv.Close()

		p := New(Config{
			Addr:           strings.TrimPrefix(srv.URL, "https://"),
			Token:          "tok",
			TargetBytes:    256 * 1024,
			ConnectTimeout: 2 * time.Second,
			ChunkTimeout:   250 * time.Millisecond,
		})
		res, err := p.Run(context.Background())
		if err != nil {
			t.Fatalf("Run() error: %v", err)
		}
		if res.Status != probe.StatusFail {
			t.Fatalf("Status = %q, want fail for 64KB cutoff", res.Status)
		}
		det := res.Details.(Details)
		if det.CutoffZone != "64KB" {
			t.Fatalf("CutoffZone = %q, want 64KB", det.CutoffZone)
		}
	})
}
