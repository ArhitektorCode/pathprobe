package pmtu

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/ArhitektorCode/pathprobe/internal/agent"
	"github.com/ArhitektorCode/pathprobe/internal/probe"
)

const (
	MinSupportedMTU     = 576
	MinIPv6MTU          = 1280
	MaxSupportedMTU     = 1600
	DefaultMinMTU       = 1200
	DefaultMaxMTU       = 1500
	DefaultRetries      = 2
	DefaultProbeTimeout = 600 * time.Millisecond

	ipv4UDPHeaderBytes = 20 + 8
	ipv6UDPHeaderBytes = 40 + 8
)

// Config configures the paired UDP Path MTU binary search probe.
type Config struct {
	Addr         string
	Token        string
	MinMTU       int
	MaxMTU       int
	Retries      int
	ProbeTimeout time.Duration
}

// Step records one candidate MTU trial during binary search.
type Step struct {
	MTU         int    `json:"mtu"`
	PayloadSize int    `json:"payload_size"`
	Passed      bool   `json:"passed"`
	RTTMs       int64  `json:"rtt_ms,omitempty"`
	Note        string `json:"note,omitempty"`
}

// Details is attached to probe.Result.Details.
type Details struct {
	Target                string `json:"target"`
	IPVersion             int    `json:"ip_version"`
	DFEnforced            bool   `json:"df_enforced"`
	PathMTU               int    `json:"path_mtu"`
	SuggestedWireGuardMTU int    `json:"suggested_wg_mtu"`
	SuggestedTCPMSS       int    `json:"suggested_tcp_mss"`
	Steps                 []Step `json:"steps"`
}

// Probe discovers the largest unfragmented UDP packet size to a pathprobe agent.
type Probe struct {
	cfg Config
}

// New creates a configured PMTU probe.
func New(cfg Config) *Probe {
	if cfg.MinMTU <= 0 {
		cfg.MinMTU = DefaultMinMTU
	}
	if cfg.MaxMTU <= 0 {
		cfg.MaxMTU = DefaultMaxMTU
	}
	if cfg.Retries <= 0 {
		cfg.Retries = DefaultRetries
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = DefaultProbeTimeout
	}
	return &Probe{cfg: cfg}
}

// Name returns the probe identifier.
func (p *Probe) Name() string {
	return "pmtu"
}

// Run performs binary-search Path MTU discovery over UDP with the Don't Fragment flag set.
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
	if p.cfg.MinMTU < MinSupportedMTU || p.cfg.MaxMTU > MaxSupportedMTU || p.cfg.MinMTU > p.cfg.MaxMTU {
		return probe.Result{}, fmt.Errorf("invalid MTU range [%d..%d] (must be within %d..%d)", p.cfg.MinMTU, p.cfg.MaxMTU, MinSupportedMTU, MaxSupportedMTU)
	}

	start := time.Now()
	raddr, err := net.ResolveUDPAddr("udp", p.cfg.Addr)
	if err != nil {
		return probe.Result{}, fmt.Errorf("resolve UDP target %q: %w", p.cfg.Addr, err)
	}

	isIPv6 := raddr.IP.To4() == nil
	ipVersion := 4
	headerBytes := ipv4UDPHeaderBytes
	wgOverhead := 60
	tcpOverhead := 40
	if isIPv6 {
		ipVersion = 6
		headerBytes = ipv6UDPHeaderBytes
		wgOverhead = 80
		tcpOverhead = 60
	}

	network := "udp4"
	if isIPv6 {
		network = "udp6"
	}
	conn, err := net.DialUDP(network, nil, raddr)
	if err != nil {
		return probe.Result{}, fmt.Errorf("dial UDP %s: %w", raddr, err)
	}
	defer conn.Close()

	if err := setDontFragment(conn, isIPv6); err != nil {
		return probe.Result{}, fmt.Errorf("enable Don't Fragment socket option: %w", err)
	}

	var (
		seq   uint32
		steps []Step
	)

	testMTU := func(mtu int) (Step, error) {
		payloadSize := mtu - headerBytes
		if payloadSize < agent.UDPHeaderSize {
			return Step{}, fmt.Errorf("MTU %d is too small for %d-byte header", mtu, headerBytes+agent.UDPHeaderSize)
		}
		step, err := p.probeSize(ctx, conn, mtu, payloadSize, &seq)
		if err != nil {
			return Step{}, err
		}
		steps = append(steps, step)
		return step, nil
	}

	// Step 1: Verify UDP reachability at the minimum MTU first (with protocol-safe sanity fallback).
	fallbackMTU := MinSupportedMTU
	if isIPv6 {
		fallbackMTU = MinIPv6MTU
	}
	low := p.cfg.MinMTU
	minStep, err := testMTU(low)
	if err != nil {
		return probe.Result{}, err
	}
	if !minStep.Passed && low > fallbackMTU {
		low = fallbackMTU
		minStep, err = testMTU(low)
		if err != nil {
			return probe.Result{}, err
		}
	}

	if !minStep.Passed {
		dur := time.Since(start)
		return probe.Result{
			Name:       p.Name(),
			Status:     probe.StatusFail,
			Summary:    fmt.Sprintf("UDP unreachable to %s (no reply even at %dB MTU)", p.cfg.Addr, low),
			Duration:   dur,
			DurationMs: dur.Milliseconds(),
			Metrics: map[string]any{
				"path_mtu": 0,
				"steps":    len(steps),
			},
			Details: Details{
				Target:     p.cfg.Addr,
				IPVersion:  ipVersion,
				DFEnforced: true,
				Steps:      steps,
			},
			Recommendations: []string{
				"Verify that the agent UDP port is open in the VPS firewall (UFW/iptables) and that UDP is not blocked on this network.",
			},
		}, nil
	}

	// Step 2: Fast-path check at MaxMTU to finish in 1 RTT on standard 1500B paths.
	best := low
	if p.cfg.MaxMTU > low {
		maxStep, err := testMTU(p.cfg.MaxMTU)
		if err != nil {
			return probe.Result{}, err
		}
		if maxStep.Passed {
			best = p.cfg.MaxMTU
		} else {
			// Step 3: Binary search in [low+1 .. MaxMTU-1].
			lo := low + 1
			hi := p.cfg.MaxMTU - 1
			for lo <= hi {
				mid := lo + (hi-lo)/2
				st, err := testMTU(mid)
				if err != nil {
					return probe.Result{}, err
				}
				if st.Passed {
					best = mid
					lo = mid + 1
				} else {
					hi = mid - 1
				}
			}
		}
	}

	suggestedWG := best - wgOverhead
	suggestedMSS := best - tcpOverhead

	status := probe.StatusOK
	summary := fmt.Sprintf("working Path MTU = %d bytes (WireGuard MTU <= %d, TCP MSS <= %d)", best, suggestedWG, suggestedMSS)
	var recs []string

	switch {
	case best < 1280:
		status = probe.StatusFail
		summary = fmt.Sprintf("severely restricted Path MTU = %d bytes (<1280; WireGuard MTU <= %d)", best, suggestedWG)
		recs = append(recs,
			fmt.Sprintf("Set WireGuard/tunnel MTU to <= %d and enable TCP MSS clamping (--clamp-mss-to-pmtu) on both ends.", suggestedWG),
		)
	case best < 1480:
		status = probe.StatusWarn
		summary = fmt.Sprintf("reduced Path MTU = %d bytes (set WireGuard MTU <= %d, TCP MSS <= %d)", best, suggestedWG, suggestedMSS)
		recs = append(recs,
			fmt.Sprintf("Path MTU is below standard 1500B (typical for PPPoE/LTE/tunnels); configure WireGuard MTU <= %d and enable TCP MSS clamping.", suggestedWG),
		)
	}

	dur := time.Since(start)
	return probe.Result{
		Name:       p.Name(),
		Status:     status,
		Summary:    summary,
		Duration:   dur,
		DurationMs: dur.Milliseconds(),
		Metrics: map[string]any{
			"path_mtu":         best,
			"suggested_wg_mtu": suggestedWG,
			"suggested_mss":    suggestedMSS,
			"ip_version":       ipVersion,
			"steps":            len(steps),
		},
		Details: Details{
			Target:                p.cfg.Addr,
			IPVersion:             ipVersion,
			DFEnforced:            true,
			PathMTU:               best,
			SuggestedWireGuardMTU: suggestedWG,
			SuggestedTCPMSS:       suggestedMSS,
			Steps:                 steps,
		},
		Recommendations: recs,
	}, nil
}

func (p *Probe) probeSize(ctx context.Context, conn *net.UDPConn, mtu, payloadSize int, seq *uint32) (Step, error) {
	replyBuf := make([]byte, agent.MaxUDPPacketBytes)
	lastNote := "timeout"

	for attempt := 0; attempt < p.cfg.Retries; attempt++ {
		if err := ctx.Err(); err != nil {
			return Step{}, err
		}

		*seq++
		curSeq := *seq
		sendTime := time.Now()

		pkt, err := agent.EncodeUDPPacket(p.cfg.Token, agent.UDPHeader{
			Type:               agent.PacketPMTU,
			SizeField:          uint16(payloadSize),
			Seq:                curSeq,
			ClientSendUnixNano: sendTime.UnixNano(),
		}, payloadSize)
		if err != nil {
			return Step{}, err
		}

		if _, err := conn.Write(pkt); err != nil {
			if isMsgTooLong(err) {
				return Step{
					MTU:         mtu,
					PayloadSize: payloadSize,
					Passed:      false,
					Note:        "local EMSGSIZE (exceeds interface/cached PMTU)",
				}, nil
			}
			lastNote = err.Error()
			continue
		}

		deadline := time.Now().Add(p.cfg.ProbeTimeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}

		for {
			if err := ctx.Err(); err != nil {
				return Step{}, err
			}
			if err := conn.SetReadDeadline(deadline); err != nil {
				return Step{}, err
			}

			n, err := conn.Read(replyBuf)
			if err != nil {
				if ctx.Err() != nil {
					return Step{}, ctx.Err()
				}
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					lastNote = "timeout (dropped or fragmented)"
					break
				}
				if isMsgTooLong(err) {
					return Step{
						MTU:         mtu,
						PayloadSize: payloadSize,
						Passed:      false,
						Note:        "ICMP Fragmentation Needed / EMSGSIZE",
					}, nil
				}
				lastNote = err.Error()
				break
			}

			hdr, decErr := agent.DecodeUDPPacket(p.cfg.Token, replyBuf[:n])
			if decErr != nil {
				continue
			}
			if hdr.Type != agent.PacketPMTUACK || hdr.Seq != curSeq {
				// Ignore stale ACKs from earlier trials.
				continue
			}
			if int(hdr.SizeField) != payloadSize {
				lastNote = fmt.Sprintf("size mismatch: sent %d, server saw %d", payloadSize, hdr.SizeField)
				break
			}

			return Step{
				MTU:         mtu,
				PayloadSize: payloadSize,
				Passed:      true,
				RTTMs:       time.Since(sendTime).Milliseconds(),
			}, nil
		}
	}

	return Step{
		MTU:         mtu,
		PayloadSize: payloadSize,
		Passed:      false,
		Note:        lastNote,
	}, nil
}

func isMsgTooLong(err error) bool {
	if isOSMsgTooLong(err) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "message too long") ||
		strings.Contains(msg, "larger than the internal message buffer") ||
		strings.Contains(msg, "larger than the maximum") ||
		strings.Contains(msg, "emsgsize") ||
		strings.Contains(msg, "10040")
}
