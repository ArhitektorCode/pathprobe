package udp

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/ArhitektorCode/pathprobe/internal/agent"
	"github.com/ArhitektorCode/pathprobe/internal/probe"
)

func TestUDPCleanStreamAgainstAgent(t *testing.T) {
	srv, err := agent.NewServer(agent.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Token:      "udp-ok-token",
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

	p := New(Config{
		Addr:         srv.Addr(),
		Token:        srv.Token(),
		Duration:     600 * time.Millisecond,
		Interval:     40 * time.Millisecond,
		WindowSize:   150 * time.Millisecond,
		ReplyTimeout: 200 * time.Millisecond,
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if res.Status != probe.StatusOK {
		t.Fatalf("Status = %q, want ok (summary=%s)", res.Status, res.Summary)
	}
	det := res.Details.(Details)
	if det.Sent < 10 || det.Received != det.Sent || det.LossPct != 0 {
		t.Fatalf("unexpected clean stream stats: %+v", det)
	}
	if det.DelayedDropDetected || det.ShapingDetected {
		t.Fatalf("unexpected drop/shaping flag on clean stream: %+v", det)
	}
}

func TestUDPDetectsDelayedDropPattern(t *testing.T) {
	token := "udp-drop-token"
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	// Respond cleanly for the first 320ms (2+ windows), then silently drop everything.
	var firstPktTime time.Time
	go func() {
		buf := make([]byte, agent.MaxUDPPacketBytes+64)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if firstPktTime.IsZero() {
				firstPktTime = time.Now()
			}
			if time.Since(firstPktTime) > 320*time.Millisecond {
				continue
			}
			hdr, err := agent.DecodeUDPPacket(token, buf[:n])
			if err != nil || hdr.Type != agent.PacketUDPProbe {
				continue
			}
			echo, err := agent.EncodeUDPPacket(token, agent.UDPHeader{
				Type:               agent.PacketUDPEcho,
				Flags:              hdr.Flags,
				SizeField:          uint16(n),
				Seq:                hdr.Seq,
				ClientSendUnixNano: hdr.ClientSendUnixNano,
			}, n)
			if err == nil {
				_, _ = pc.WriteTo(echo, peer)
			}
		}
	}()

	p := New(Config{
		Addr:         pc.LocalAddr().String(),
		Token:        token,
		Duration:     900 * time.Millisecond,
		Interval:     30 * time.Millisecond,
		WindowSize:   150 * time.Millisecond,
		ReplyTimeout: 150 * time.Millisecond,
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want fail (summary=%s)", res.Status, res.Summary)
	}
	det := res.Details.(Details)
	if !det.DelayedDropDetected {
		t.Fatalf("expected DelayedDropDetected=true, got %+v (windows=%+v)", det, det.Windows)
	}
	if det.CutoffSecond <= 0 {
		t.Fatalf("expected CutoffSecond > 0, got %v", det.CutoffSecond)
	}
}

func TestUDPBlackholeAndCancellation(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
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
		Duration:     300 * time.Millisecond,
		Interval:     50 * time.Millisecond,
		WindowSize:   150 * time.Millisecond,
		ReplyTimeout: 100 * time.Millisecond,
	})
	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	if res.Status != probe.StatusFail || res.Details.(Details).LossPct != 100 {
		t.Fatalf("expected 100%% loss fail, got %+v", res)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Run(ctx); err == nil {
		t.Fatal("expected context cancellation error")
	}
}

func TestUDPRejectsTruncatedEchoAndSurvivesTransientReadError(t *testing.T) {
	token := "trunc-tok"
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	// Respond with header-only 28-byte packets even though full payload echo was requested.
	go func() {
		buf := make([]byte, agent.MaxUDPPacketBytes+64)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hdr, err := agent.DecodeUDPPacket(token, buf[:n])
			if err != nil || hdr.Type != agent.PacketUDPProbe {
				continue
			}
			truncated, err := agent.EncodeUDPPacket(token, agent.UDPHeader{
				Type:               agent.PacketUDPEcho,
				Flags:              hdr.Flags,
				SizeField:          uint16(agent.UDPHeaderSize),
				Seq:                hdr.Seq,
				ClientSendUnixNano: hdr.ClientSendUnixNano,
			}, agent.UDPHeaderSize)
			if err == nil {
				_, _ = pc.WriteTo(truncated, peer)
			}
		}
	}()

	p := New(Config{
		Addr:         pc.LocalAddr().String(),
		Token:        token,
		Duration:     300 * time.Millisecond,
		Interval:     50 * time.Millisecond,
		WindowSize:   150 * time.Millisecond,
		ReplyTimeout: 100 * time.Millisecond,
	})
	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}
	det := res.Details.(Details)
	if det.Received != 0 {
		t.Fatalf("truncated echoes should not be counted as received, got %d/%d", det.Received, det.Sent)
	}

	// Verify reader survives transient ICMP Port Unreachable (closed port) and still receives once responder starts.
	tmpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	reboundAddr := tmpConn.LocalAddr().String()
	_ = tmpConn.Close()

	reboundReady := make(chan struct{})
	var reboundPC net.PacketConn
	go func() {
		// Leave port closed for 180ms so early probes trigger WSAECONNRESET / ECONNREFUSED on Read.
		time.Sleep(180 * time.Millisecond)
		var bindErr error
		reboundPC, bindErr = net.ListenPacket("udp4", reboundAddr)
		close(reboundReady)
		if bindErr != nil {
			return
		}
		buf := make([]byte, agent.MaxUDPPacketBytes+64)
		for {
			n, peer, err := reboundPC.ReadFrom(buf)
			if err != nil {
				return
			}
			hdr, err := agent.DecodeUDPPacket(token, buf[:n])
			if err != nil || hdr.Type != agent.PacketUDPProbe {
				continue
			}
			echo, err := agent.EncodeUDPPacket(token, agent.UDPHeader{
				Type:               agent.PacketUDPEcho,
				Flags:              hdr.Flags,
				SizeField:          uint16(n),
				Seq:                hdr.Seq,
				ClientSendUnixNano: hdr.ClientSendUnixNano,
			}, n)
			if err == nil {
				_, _ = reboundPC.WriteTo(echo, peer)
			}
		}
	}()
	defer func() {
		<-reboundReady
		if reboundPC != nil {
			_ = reboundPC.Close()
		}
	}()

	p2 := New(Config{
		Addr:         reboundAddr,
		Token:        token,
		Duration:     600 * time.Millisecond,
		Interval:     40 * time.Millisecond,
		WindowSize:   150 * time.Millisecond,
		ReplyTimeout: 150 * time.Millisecond,
	})
	res2, err := p2.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() after transient ICMP error failed: %v", err)
	}
	det2 := res2.Details.(Details)
	if det2.Received == 0 {
		t.Fatalf("reader exited prematurely on transient read error; received 0/%d after responder bound", det2.Sent)
	}
}
