package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultListenAddr    = ":47900"
	DefaultIdleTimeout   = 10 * time.Minute
	DefaultMaxPayload    = 4 * 1024 * 1024 // 4 MiB safety cap
	DefaultMaxUDPPerSec  = 400
	DefaultMaxConcurrent = 16
)

// ServerConfig configures the ephemeral paired diagnostic agent (`serve`).
type ServerConfig struct {
	ListenAddr    string
	Token         string
	Version       string
	IdleTimeout   time.Duration
	MaxPayload    int
	MaxUDPPerSec  int
	MaxConcurrent int
}

// Server exposes authenticated TCP/TLS and UDP endpoints on the same port.
type Server struct {
	cfg             ServerConfig
	token           string
	tokenHash       [sha256.Size]byte
	certFingerprint string
	tlsCert         tls.Certificate

	tcpListener net.Listener
	udpConn     net.PacketConn
	httpServer  *http.Server
	udpPort     int

	lastActivity atomic.Int64
	activeReqs   chan struct{}
	udpLimiter   *tokenBucket

	closeOnce sync.Once
}

// GenerateToken returns a cryptographically random 32-char hex token.
func GenerateToken() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// NewServer prepares an ephemeral TLS certificate and validates configuration.
func NewServer(cfg ServerConfig) (*Server, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = DefaultListenAddr
	}
	if cfg.MaxPayload <= 0 {
		cfg.MaxPayload = DefaultMaxPayload
	}
	if cfg.MaxUDPPerSec <= 0 {
		cfg.MaxUDPPerSec = DefaultMaxUDPPerSec
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = DefaultMaxConcurrent
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}

	token := strings.TrimSpace(cfg.Token)
	if token == "" {
		var err error
		token, err = GenerateToken()
		if err != nil {
			return nil, err
		}
	}

	cert, fp, err := generateEphemeralCert()
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg:             cfg,
		token:           token,
		tokenHash:       sha256.Sum256([]byte(token)),
		certFingerprint: fp,
		tlsCert:         cert,
		activeReqs:      make(chan struct{}, cfg.MaxConcurrent),
		udpLimiter:      newTokenBucket(cfg.MaxUDPPerSec),
	}
	s.touchActivity()
	return s, nil
}

// Token returns the active authentication token.
func (s *Server) Token() string { return s.token }

// CertFingerprint returns the SHA-256 hex digest of the ephemeral TLS leaf certificate.
func (s *Server) CertFingerprint() string { return s.certFingerprint }

// Start binds both TCP and UDP listeners on the same port and begins serving until ctx is canceled or IdleTimeout elapses.
func (s *Server) Start(ctx context.Context) error {
	if err := s.Listen(); err != nil {
		return err
	}
	return s.Serve(ctx)
}

// Listen binds the TCP and UDP sockets. Useful in tests to inspect ephemeral port assignments before Serve.
func (s *Server) Listen() error {
	tcpLn, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen tcp %s: %w", s.cfg.ListenAddr, err)
	}

	// Bind UDP on the exact port assigned to TCP (supports :0 ephemeral ports in tests).
	host, portStr, err := net.SplitHostPort(tcpLn.Addr().String())
	if err != nil {
		_ = tcpLn.Close()
		return fmt.Errorf("parse tcp addr: %w", err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil {
		_ = tcpLn.Close()
		return fmt.Errorf("parse tcp port: %w", err)
	}

	udpBind := net.JoinHostPort(host, portStr)
	if origHost, _, splitErr := net.SplitHostPort(s.cfg.ListenAddr); splitErr == nil && origHost == "" {
		udpBind = ":" + portStr
	}

	udpConn, err := net.ListenPacket("udp", udpBind)
	if err != nil {
		_ = tcpLn.Close()
		return fmt.Errorf("listen udp %s: %w", udpBind, err)
	}

	s.tcpListener = tcpLn
	s.udpConn = udpConn
	s.udpPort = portNum

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", s.withAuthAndLimit(s.handleHealth))
	mux.HandleFunc("/v1/payload", s.withAuthAndLimit(s.handlePayload))

	s.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{s.tlsCert},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"h2", "http/1.1"},
		},
	}
	return nil
}

// Addr returns the bound TCP address (host:port) after Listen().
func (s *Server) Addr() string {
	if s.tcpListener == nil {
		return ""
	}
	return s.tcpListener.Addr().String()
}

// Serve runs the TCP/TLS HTTP server and UDP loop until ctx is canceled or IdleTimeout expires.
func (s *Server) Serve(ctx context.Context) error {
	if s.tcpListener == nil || s.udpConn == nil {
		return errors.New("server listeners are not initialized; call Listen first")
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	tlsLn := tls.NewListener(s.tcpListener, s.httpServer.TLSConfig)

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := s.httpServer.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("tcp/tls server: %w", err)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		s.serveUDP(runCtx)
	}()

	var idleReason atomic.Bool
	if s.cfg.IdleTimeout > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			checkEvery := s.cfg.IdleTimeout / 4
			if checkEvery > 5*time.Second {
				checkEvery = 5 * time.Second
			}
			if checkEvery < 50*time.Millisecond {
				checkEvery = 50 * time.Millisecond
			}
			ticker := time.NewTicker(checkEvery)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-ticker.C:
					last := time.Unix(0, s.lastActivity.Load())
					if time.Since(last) >= s.cfg.IdleTimeout {
						idleReason.Store(true)
						cancel()
						return
					}
				}
			}
		}()
	}

	var serveErr error
	select {
	case <-runCtx.Done():
	case serveErr = <-errCh:
		cancel()
	}

	s.shutdown()
	wg.Wait()

	if serveErr != nil {
		return serveErr
	}
	if idleReason.Load() {
		return ErrIdleTimeout
	}
	return nil
}

// ErrIdleTimeout indicates the server shut down cleanly due to inactivity.
var ErrIdleTimeout = errors.New("idle timeout reached")

func (s *Server) shutdown() {
	s.closeOnce.Do(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if s.httpServer != nil {
			_ = s.httpServer.Shutdown(shutCtx)
		}
		if s.udpConn != nil {
			_ = s.udpConn.Close()
		}
	})
}

func (s *Server) touchActivity() {
	s.lastActivity.Store(time.Now().UnixNano())
}

func (s *Server) withAuthAndLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		providedHash := sha256.Sum256([]byte(r.Header.Get(HeaderTokenName)))
		if subtle.ConstantTimeCompare(providedHash[:], s.tokenHash[:]) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		s.touchActivity()

		select {
		case s.activeReqs <- struct{}{}:
			defer func() { <-s.activeReqs }()
		default:
			http.Error(w, "too many concurrent requests", http.StatusTooManyRequests)
			return
		}

		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(HealthResponse{
		Status:  "ok",
		Version: s.cfg.Version,
		UDPPort: s.udpPort,
	})
}

func (s *Server) handlePayload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	totalBytes := 256 * 1024
	if raw := r.URL.Query().Get("bytes"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 || n > s.cfg.MaxPayload {
			http.Error(w, fmt.Sprintf("bytes must be between 1 and %d", s.cfg.MaxPayload), http.StatusBadRequest)
			return
		}
		totalBytes = n
	}

	chunkSize := 4096
	if raw := r.URL.Query().Get("chunk"); raw != "" {
		c, err := strconv.Atoi(raw)
		if err != nil || c < 256 || c > 65536 {
			http.Error(w, "chunk must be between 256 and 65536", http.StatusBadRequest)
			return
		}
		chunkSize = c
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(totalBytes))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)

	// Fill with pseudo-random non-zero bytes so stream traffic is not trivially compressible.
	chunk := make([]byte, chunkSize)
	_, _ = rand.Read(chunk)

	written := 0
	for written < totalBytes {
		if r.Context().Err() != nil {
			return
		}
		rem := totalBytes - written
		toWrite := chunk
		if rem < len(toWrite) {
			toWrite = chunk[:rem]
		}
		n, err := w.Write(toWrite)
		if err != nil {
			return
		}
		written += n
		if flusher != nil {
			flusher.Flush()
		}
	}
}

func (s *Server) serveUDP(ctx context.Context) {
	buf := make([]byte, MaxUDPPacketBytes+64)
	for {
		n, peerAddr, err := s.udpConn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}

		hdr, err := DecodeUDPPacket(s.token, buf[:n])
		if err != nil {
			// Silently drop unauthenticated or malformed UDP packets to prevent reflection/amplification.
			continue
		}

		if !s.udpLimiter.allow() {
			continue
		}
		s.touchActivity()

		var reply []byte
		switch hdr.Type {
		case PacketPMTU:
			// Reply with a compact 28-byte ACK carrying the received UDP payload size
			// so reverse-path MTU limits cannot mask a successful forward-path packet.
			reply, err = EncodeUDPPacket(s.token, UDPHeader{
				Type:               PacketPMTUACK,
				Flags:              0,
				SizeField:          uint16(n),
				Seq:                hdr.Seq,
				ClientSendUnixNano: hdr.ClientSendUnixNano,
			}, UDPHeaderSize)
		case PacketUDPProbe:
			replySize := UDPHeaderSize
			if (hdr.Flags & FlagEchoFullPayload) != 0 {
				replySize = n
				if replySize > MaxUDPPacketBytes {
					replySize = MaxUDPPacketBytes
				}
			}
			reply, err = EncodeUDPPacket(s.token, UDPHeader{
				Type:               PacketUDPEcho,
				Flags:              hdr.Flags,
				SizeField:          uint16(n),
				Seq:                hdr.Seq,
				ClientSendUnixNano: hdr.ClientSendUnixNano,
			}, replySize)
		default:
			continue
		}
		if err != nil {
			continue
		}
		_, _ = s.udpConn.WriteTo(reply, peerAddr)
	}
}

func generateEphemeralCert() (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("generate tls key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("generate serial: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "pathprobe-agent"},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"pathprobe-agent", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("create tls cert: %w", err)
	}

	sum := sha256.Sum256(der)
	fp := hex.EncodeToString(sum[:])

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, fp, nil
}

type tokenBucket struct {
	mu       sync.Mutex
	rate     float64
	capacity float64
	tokens   float64
	last     time.Time
}

func newTokenBucket(perSec int) *tokenBucket {
	capVal := float64(perSec)
	if capVal < 10 {
		capVal = 10
	}
	return &tokenBucket{
		rate:     float64(perSec),
		capacity: capVal,
		tokens:   capVal,
		last:     time.Now(),
	}
}

func (b *tokenBucket) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(b.last).Seconds()
	b.last = now

	b.tokens += elapsed * b.rate
	if b.tokens > b.capacity {
		b.tokens = b.capacity
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}
