package pmtu

import (
	"context"
	"errors"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/ArhitektorCode/pathprobe/internal/agent"
	"github.com/ArhitektorCode/pathprobe/internal/probe"
)

// startMTUConstrainedUDPResponder simulates an agent behind a path with a fixed max wire MTU.
func startMTUConstrainedUDPResponder(t *testing.T, token string, maxWireMTU int) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}

	go func() {
		buf := make([]byte, agent.MaxUDPPacketBytes+64)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			// Drop packets whose simulated IPv4+UDP wire size exceeds maxWireMTU.
			if n+ipv4UDPHeaderBytes > maxWireMTU {
				continue
			}
			hdr, err := agent.DecodeUDPPacket(token, buf[:n])
			if err != nil || hdr.Type != agent.PacketPMTU {
				continue
			}
			ack, err := agent.EncodeUDPPacket(token, agent.UDPHeader{
				Type:               agent.PacketPMTUACK,
				SizeField:          uint16(n),
				Seq:                hdr.Seq,
				ClientSendUnixNano: hdr.ClientSendUnixNano,
			}, agent.UDPHeaderSize)
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(ack, peer)
		}
	}()

	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func TestPMTUBinarySearchFindsExactConstrainedMTU(t *testing.T) {
	token := "pmtu-test-token"
	addr, cleanup := startMTUConstrainedUDPResponder(t, token, 1380)
	defer cleanup()

	p := New(Config{
		Addr:         addr,
		Token:        token,
		MinMTU:       1200,
		MaxMTU:       1500,
		Retries:      1,
		ProbeTimeout: 80 * time.Millisecond,
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusWarn {
		t.Fatalf("Status = %q, want %q for reduced 1380B MTU (summary=%s)", res.Status, probe.StatusWarn, res.Summary)
	}

	details := res.Details.(Details)
	if details.PathMTU != 1380 {
		t.Fatalf("PathMTU = %d, want 1380 (steps=%+v)", details.PathMTU, details.Steps)
	}
	if details.SuggestedWireGuardMTU != 1320 {
		t.Fatalf("SuggestedWireGuardMTU = %d, want 1320", details.SuggestedWireGuardMTU)
	}
	if details.SuggestedTCPMSS != 1340 {
		t.Fatalf("SuggestedTCPMSS = %d, want 1340", details.SuggestedTCPMSS)
	}
	if !details.DFEnforced {
		t.Fatal("expected DFEnforced=true")
	}
}

func TestPMTUFastPathAt1500(t *testing.T) {
	token := "pmtu-fast-token"
	addr, cleanup := startMTUConstrainedUDPResponder(t, token, 1500)
	defer cleanup()

	p := New(Config{
		Addr:         addr,
		Token:        token,
		MinMTU:       1200,
		MaxMTU:       1500,
		Retries:      1,
		ProbeTimeout: 100 * time.Millisecond,
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusOK {
		t.Fatalf("Status = %q, want ok (summary=%s)", res.Status, res.Summary)
	}
	details := res.Details.(Details)
	if details.PathMTU != 1500 {
		t.Fatalf("PathMTU = %d, want 1500", details.PathMTU)
	}
	// Fast path: 1 min sanity check + 1 max check = 2 steps.
	if len(details.Steps) != 2 {
		t.Fatalf("len(Steps) = %d, want 2 on fast-path 1500", len(details.Steps))
	}
}

func TestPMTUUnreachableReturnsFail(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	// Drain without replying.
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()

	p := New(Config{
		Addr:         pc.LocalAddr().String(),
		Token:        "tok",
		MinMTU:       1200,
		MaxMTU:       1500,
		Retries:      1,
		ProbeTimeout: 60 * time.Millisecond,
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want fail", res.Status)
	}
	if res.Details.(Details).PathMTU != 0 {
		t.Fatalf("PathMTU = %d, want 0", res.Details.(Details).PathMTU)
	}
}

func TestIsMsgTooLongAndLowMTUStatus(t *testing.T) {
	if !isMsgTooLong(errors.New("A message sent on a datagram socket was larger than the internal message buffer")) {
		t.Fatal("expected Windows datagram buffer error text to match isMsgTooLong")
	}
	if runtime.GOOS == "windows" {
		if !isMsgTooLong(syscall.Errno(10040)) {
			t.Fatal("expected WSAEMSGSIZE (10040) to match isMsgTooLong on Windows")
		}
	}

	token := "low-mtu-tok"
	addr, cleanup := startMTUConstrainedUDPResponder(t, token, 1100)
	defer cleanup()

	p := New(Config{
		Addr:         addr,
		Token:        token,
		MinMTU:       1200,
		MaxMTU:       1500,
		Retries:      1,
		ProbeTimeout: 60 * time.Millisecond,
	})
	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want fail for <1280 MTU", res.Status)
	}
	det := res.Details.(Details)
	if det.PathMTU != 1100 {
		t.Fatalf("PathMTU = %d, want 1100", det.PathMTU)
	}
}
