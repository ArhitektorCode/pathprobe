package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestUDPPacketEncodeDecodeAndTamperDetection(t *testing.T) {
	token := "super-secret-token"
	pkt, err := EncodeUDPPacket(token, UDPHeader{
		Type:               PacketPMTU,
		Flags:              FlagEchoFullPayload,
		SizeField:          1200,
		Seq:                42,
		ClientSendUnixNano: 123456789,
	}, 512)
	if err != nil {
		t.Fatalf("EncodeUDPPacket: %v", err)
	}
	if len(pkt) != 512 {
		t.Fatalf("len(pkt) = %d, want 512", len(pkt))
	}

	hdr, err := DecodeUDPPacket(token, pkt)
	if err != nil {
		t.Fatalf("DecodeUDPPacket: %v", err)
	}
	if hdr.Type != PacketPMTU || hdr.Seq != 42 || hdr.SizeField != 1200 || hdr.ClientSendUnixNano != 123456789 {
		t.Fatalf("decoded header mismatch: %+v", hdr)
	}

	// Wrong token must fail auth.
	if _, err := DecodeUDPPacket("wrong-token", pkt); !errors.Is(err, ErrBadAuth) {
		t.Fatalf("wrong token err = %v, want ErrBadAuth", err)
	}

	// Tampered header byte must fail auth.
	pkt[10] ^= 0xff
	if _, err := DecodeUDPPacket(token, pkt); !errors.Is(err, ErrBadAuth) {
		t.Fatalf("tampered header err = %v, want ErrBadAuth", err)
	}
}

func TestServerTCPAuthPayloadUDPAndIdleShutdown(t *testing.T) {
	srv, err := NewServer(ServerConfig{
		ListenAddr:  "127.0.0.1:0",
		Version:     "0.2.0-test",
		IdleTimeout: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ctx)
	}()

	addr := srv.Addr()
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					sum := sha256.Sum256(rawCerts[0])
					if hex.EncodeToString(sum[:]) != srv.CertFingerprint() {
						return errors.New("cert fingerprint mismatch")
					}
					return nil
				},
			},
		},
		Timeout: 2 * time.Second,
	}

	// 1. Unauthorized health request must be rejected.
	resp, err := client.Get("https://" + addr + "/v1/health")
	if err != nil {
		t.Fatalf("GET health (no auth): %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", resp.StatusCode)
	}

	// 2. Authorized health check passes and reports matching UDP port.
	req, _ := http.NewRequest(http.MethodGet, "https://"+addr+"/v1/health", nil)
	req.Header.Set(HeaderTokenName, srv.Token())
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET health (auth): %v", err)
	}
	var health HealthResponse
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	resp.Body.Close()
	if health.Status != "ok" || health.UDPPort <= 0 {
		t.Fatalf("unexpected health response: %+v", health)
	}

	// 3. Payload endpoint streams exact requested byte count.
	pReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://%s/v1/payload?bytes=65536&chunk=4096", addr), nil)
	pReq.Header.Set(HeaderTokenName, srv.Token())
	pResp, err := client.Do(pReq)
	if err != nil {
		t.Fatalf("GET payload: %v", err)
	}
	n, err := io.Copy(io.Discard, pResp.Body)
	pResp.Body.Close()
	if err != nil || n != 65536 {
		t.Fatalf("payload read = %d, err = %v; want 65536, nil", n, err)
	}

	// 4. UDP PMTU and full-size Echo work with valid token and drop bad tokens.
	udpConn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatalf("Dial udp: %v", err)
	}
	defer udpConn.Close()

	pmtuPkt, _ := EncodeUDPPacket(srv.Token(), UDPHeader{Type: PacketPMTU, Seq: 7}, 900)
	if _, err := udpConn.Write(pmtuPkt); err != nil {
		t.Fatalf("udp write pmtu: %v", err)
	}
	_ = udpConn.SetReadDeadline(time.Now().Add(time.Second))
	replyBuf := make([]byte, MaxUDPPacketBytes)
	rn, err := udpConn.Read(replyBuf)
	if err != nil {
		t.Fatalf("udp read pmtu ack: %v", err)
	}
	if rn != UDPHeaderSize {
		t.Fatalf("PMTU ACK size = %d, want compact %d", rn, UDPHeaderSize)
	}
	ackHdr, err := DecodeUDPPacket(srv.Token(), replyBuf[:rn])
	if err != nil || ackHdr.Type != PacketPMTUACK || ackHdr.Seq != 7 || ackHdr.SizeField != 900 {
		t.Fatalf("unexpected PMTU ACK: %+v, err=%v", ackHdr, err)
	}

	echoPkt, _ := EncodeUDPPacket(srv.Token(), UDPHeader{
		Type:  PacketUDPProbe,
		Flags: FlagEchoFullPayload,
		Seq:   9,
	}, 512)
	if _, err := udpConn.Write(echoPkt); err != nil {
		t.Fatalf("udp write echo: %v", err)
	}
	_ = udpConn.SetReadDeadline(time.Now().Add(time.Second))
	rn, err = udpConn.Read(replyBuf)
	if err != nil {
		t.Fatalf("udp read echo: %v", err)
	}
	if rn != 512 {
		t.Fatalf("full echo size = %d, want 512", rn)
	}

	// 5. Server shuts down cleanly on IdleTimeout.
	select {
	case err := <-serveDone:
		if !errors.Is(err, ErrIdleTimeout) {
			t.Fatalf("Serve() err = %v, want ErrIdleTimeout", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not shut down after idle timeout")
	}
}
