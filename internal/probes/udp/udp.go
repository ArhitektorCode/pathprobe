package udp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ArhitektorCode/pathprobe/internal/agent"
	"github.com/ArhitektorCode/pathprobe/internal/probe"
)

const (
	DefaultDuration     = 12 * time.Second
	DefaultInterval     = 100 * time.Millisecond
	DefaultWindowSize   = time.Second
	DefaultReplyTimeout = time.Second
)

// DefaultPacketSizes cycles through WireGuard-handshake-like (148B), medium (512B), and data (1180B) datagrams.
func DefaultPacketSizes() []int {
	return []int{148, 512, 1180}
}

// Config configures the time-windowed UDP loss/jitter/shaping probe.
type Config struct {
	Addr         string
	Token        string
	Duration     time.Duration
	Interval     time.Duration
	WindowSize   time.Duration
	ReplyTimeout time.Duration
	PacketSizes  []int
}

// WindowStat summarizes UDP telemetry for one time bucket (default 1 second).
type WindowStat struct {
	Index    int     `json:"index"`
	StartSec float64 `json:"start_sec"`
	Sent     int     `json:"sent"`
	Received int     `json:"received"`
	LossPct  float64 `json:"loss_pct"`
	AvgRTTMs float64 `json:"avg_rtt_ms,omitempty"`
	P95RTTMs float64 `json:"p95_rtt_ms,omitempty"`
	JitterMs float64 `json:"jitter_ms,omitempty"`
}

// Details is attached to probe.Result.Details.
type Details struct {
	Target              string       `json:"target"`
	Sent                int          `json:"sent"`
	Received            int          `json:"received"`
	LossPct             float64      `json:"loss_pct"`
	AvgRTTMs            float64      `json:"avg_rtt_ms,omitempty"`
	P95RTTMs            float64      `json:"p95_rtt_ms,omitempty"`
	JitterMs            float64      `json:"jitter_ms,omitempty"`
	DelayedDropDetected bool         `json:"delayed_drop_detected"`
	CutoffSecond        float64      `json:"cutoff_second,omitempty"`
	ShapingDetected     bool         `json:"shaping_detected"`
	Windows             []WindowStat `json:"windows"`
}

// Probe measures UDP packet loss, RTT, jitter, and delayed DPI drop/shaping over time.
type Probe struct {
	cfg Config
}

// New creates a configured UDP time-window probe.
func New(cfg Config) *Probe {
	if cfg.Duration <= 0 {
		cfg.Duration = DefaultDuration
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.WindowSize <= 0 {
		cfg.WindowSize = DefaultWindowSize
	}
	if cfg.ReplyTimeout <= 0 {
		cfg.ReplyTimeout = DefaultReplyTimeout
	}
	if len(cfg.PacketSizes) == 0 {
		cfg.PacketSizes = DefaultPacketSizes()
	}
	return &Probe{cfg: cfg}
}

// Name returns the probe identifier.
func (p *Probe) Name() string {
	return "udp"
}

type sentMeta struct {
	sentAt time.Time
	window int
	size   int
	acked  bool
}

type windowAccum struct {
	sent     int
	received int
	rttsMs   []float64
}

// Run executes the continuous UDP probe stream and evaluates per-window loss and latency trends.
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
	for _, sz := range p.cfg.PacketSizes {
		if sz < agent.UDPHeaderSize || sz > agent.MaxUDPPacketBytes {
			return probe.Result{}, fmt.Errorf("invalid UDP packet size %d (must be %d..%d)", sz, agent.UDPHeaderSize, agent.MaxUDPPacketBytes)
		}
	}

	raddr, err := net.ResolveUDPAddr("udp", p.cfg.Addr)
	if err != nil {
		return probe.Result{}, fmt.Errorf("resolve UDP target %q: %w", p.cfg.Addr, err)
	}
	network := "udp4"
	if raddr.IP.To4() == nil {
		network = "udp6"
	}
	conn, err := net.DialUDP(network, nil, raddr)
	if err != nil {
		return probe.Result{}, fmt.Errorf("dial UDP %s: %w", raddr, err)
	}

	numWindows := int(math.Ceil(float64(p.cfg.Duration) / float64(p.cfg.WindowSize)))
	if numWindows < 1 {
		numWindows = 1
	}

	var (
		mu      sync.Mutex
		sentMap = make(map[uint32]*sentMeta)
		accums  = make([]windowAccum, numWindows)
		allRTTs []float64
	)

	var (
		closing  atomic.Bool
		readerWg sync.WaitGroup
	)
	closeConn := func() {
		closing.Store(true)
		_ = conn.Close()
		readerWg.Wait()
	}

	readerWg.Add(1)
	go func() {
		defer readerWg.Done()
		buf := make([]byte, agent.MaxUDPPacketBytes+64)
		for {
			n, readErr := conn.Read(buf)
			if readErr != nil {
				if closing.Load() || errors.Is(readErr, net.ErrClosed) {
					return
				}
				// Connected UDP sockets surface transient ICMP errors (e.g. WSAECONNRESET / ECONNREFUSED);
				// keep reading so later replies are not silently lost.
				continue
			}
			recvTime := time.Now()
			hdr, decErr := agent.DecodeUDPPacket(p.cfg.Token, buf[:n])
			if decErr != nil || hdr.Type != agent.PacketUDPEcho {
				continue
			}

			mu.Lock()
			rec, ok := sentMap[hdr.Seq]
			if ok && !rec.acked && n == rec.size && int(hdr.SizeField) == rec.size {
				rec.acked = true
				rttMs := float64(recvTime.Sub(rec.sentAt).Microseconds()) / 1000.0
				accums[rec.window].received++
				accums[rec.window].rttsMs = append(accums[rec.window].rttsMs, rttMs)
				allRTTs = append(allRTTs, rttMs)
			}
			mu.Unlock()
		}
	}()

	start := time.Now()
	endTime := start.Add(p.cfg.Duration)
	ticker := time.NewTicker(p.cfg.Interval)
	defer ticker.Stop()

	var seq uint32
	sendOne := func(now time.Time) error {
		elapsed := now.Sub(start)
		winIdx := int(elapsed / p.cfg.WindowSize)
		if winIdx >= numWindows {
			winIdx = numWindows - 1
		}
		if winIdx < 0 {
			winIdx = 0
		}

		seq++
		size := p.cfg.PacketSizes[int(seq-1)%len(p.cfg.PacketSizes)]
		pkt, encErr := agent.EncodeUDPPacket(p.cfg.Token, agent.UDPHeader{
			Type:               agent.PacketUDPProbe,
			Flags:              agent.FlagEchoFullPayload,
			SizeField:          uint16(size),
			Seq:                seq,
			ClientSendUnixNano: now.UnixNano(),
		}, size)
		if encErr != nil {
			return encErr
		}

		mu.Lock()
		sentMap[seq] = &sentMeta{sentAt: now, window: winIdx, size: size}
		accums[winIdx].sent++
		mu.Unlock()

		// Local write failures count as packet loss rather than aborting the time-series.
		_, _ = conn.Write(pkt)
		return nil
	}

	if err := sendOne(start); err != nil {
		closeConn()
		return probe.Result{}, err
	}

sendLoop:
	for {
		select {
		case <-ctx.Done():
			closeConn()
			return probe.Result{}, ctx.Err()
		case tickTime := <-ticker.C:
			if !tickTime.Before(endTime) {
				break sendLoop
			}
			if err := sendOne(tickTime); err != nil {
				closeConn()
				return probe.Result{}, err
			}
		}
	}

	// Wait briefly for in-flight replies before closing the socket.
	grace := p.cfg.ReplyTimeout
	if grace > time.Second {
		grace = time.Second
	}
	graceTimer := time.NewTimer(grace)
	select {
	case <-ctx.Done():
		graceTimer.Stop()
		closeConn()
		return probe.Result{}, ctx.Err()
	case <-graceTimer.C:
	}

	closeConn()

	dur := time.Since(start)
	windows := make([]WindowStat, 0, numWindows)
	totalSent := 0
	totalRecv := 0
	for i, acc := range accums {
		if acc.sent == 0 {
			continue
		}
		totalSent += acc.sent
		totalRecv += acc.received
		loss := 100.0 * float64(acc.sent-acc.received) / float64(acc.sent)
		avg, p95, jit := computeRTTStats(acc.rttsMs)
		windows = append(windows, WindowStat{
			Index:    i,
			StartSec: round1(float64(i) * p.cfg.WindowSize.Seconds()),
			Sent:     acc.sent,
			Received: acc.received,
			LossPct:  round1(loss),
			AvgRTTMs: avg,
			P95RTTMs: p95,
			JitterMs: jit,
		})
	}

	totalLoss := 0.0
	if totalSent > 0 {
		totalLoss = round1(100.0 * float64(totalSent-totalRecv) / float64(totalSent))
	}
	avgRTT, p95RTT, jitter := computeRTTStats(allRTTs)
	delayedDrop, cutoffSec, shaping := analyzeTimeSeries(windows)

	det := Details{
		Target:              p.cfg.Addr,
		Sent:                totalSent,
		Received:            totalRecv,
		LossPct:             totalLoss,
		AvgRTTMs:            avgRTT,
		P95RTTMs:            p95RTT,
		JitterMs:            jitter,
		DelayedDropDetected: delayedDrop,
		CutoffSecond:        cutoffSec,
		ShapingDetected:     shaping,
		Windows:             windows,
	}

	status := probe.StatusOK
	summary := fmt.Sprintf("UDP clean over %.0fs: %d/%d packets (%.1f%% loss, avg %.1fms, p95 %.1fms, jitter %.1fms)",
		p.cfg.Duration.Seconds(), totalRecv, totalSent, totalLoss, avgRTT, p95RTT, jitter)
	var recs []string

	switch {
	case totalRecv == 0:
		status = probe.StatusFail
		summary = fmt.Sprintf("UDP 100%% loss (%d sent, 0 received) to %s", totalSent, p.cfg.Addr)
		recs = append(recs, "UDP to this VPS is blocked or closed by firewall; use TCP-based transports (VLESS+Reality or XHTTP) or open the agent UDP port.")
	case delayedDrop:
		status = probe.StatusFail
		summary = fmt.Sprintf("delayed UDP cutoff detected at ~%.1fs (total loss %.1f%%, %d/%d received)", cutoffSec, totalLoss, totalRecv, totalSent)
		recs = append(recs,
			"UDP passes initially but is dropped after a few seconds (typical stateful UDP DPI/middlebox rule); avoid raw WireGuard/QUIC on this hop and prefer TCP Reality/XHTTP.",
		)
	case totalLoss >= 20.0:
		status = probe.StatusFail
		summary = fmt.Sprintf("severe UDP packet loss: %.1f%% (%d/%d received, avg %.1fms)", totalLoss, totalRecv, totalSent, avgRTT)
		recs = append(recs, "High UDP packet loss will degrade WireGuard/QUIC severely; consider TCP-based transports or a different route.")
	case shaping:
		status = probe.StatusWarn
		summary = fmt.Sprintf("delayed UDP degradation/shaping detected (loss %.1f%%, avg %.1fms, p95 %.1fms)", totalLoss, avgRTT, p95RTT)
		recs = append(recs, "UDP latency or loss worsened significantly over time; keep a TCP fallback transport ready.")
	case totalLoss >= 3.0 || jitter >= 30.0:
		status = probe.StatusWarn
		summary = fmt.Sprintf("UDP degraded: %.1f%% loss, avg %.1fms, p95 %.1fms, jitter %.1fms", totalLoss, avgRTT, p95RTT, jitter)
		recs = append(recs, "Moderate UDP loss/jitter detected; monitor voice calls and consider AmneziaWG/Hysteria2 congestion tuning or TCP fallback.")
	}

	return probe.Result{
		Name:       p.Name(),
		Status:     status,
		Summary:    summary,
		Duration:   dur,
		DurationMs: dur.Milliseconds(),
		Metrics: map[string]any{
			"sent":          totalSent,
			"received":      totalRecv,
			"loss_pct":      totalLoss,
			"avg_rtt_ms":    avgRTT,
			"p95_rtt_ms":    p95RTT,
			"jitter_ms":     jitter,
			"delayed_drop":  delayedDrop,
			"cutoff_second": cutoffSec,
			"shaping":       shaping,
		},
		Details:         det,
		Recommendations: recs,
	}, nil
}

// analyzeTimeSeries detects delayed UDP cutoffs (passes initially, then drops >=80%)
// and progressive shaping (rising latency or loss in later windows).
func analyzeTimeSeries(windows []WindowStat) (delayedDrop bool, cutoffSec float64, shaping bool) {
	if len(windows) < 4 {
		return false, 0, false
	}

	// Detect delayed cutoff: >=2 healthy initial windows followed by >=3 consecutive >=80% loss windows
	// (or >=2 consecutive >=80% loss windows reaching the end of the series).
	healthyPrefix := 0
	for i, w := range windows {
		if w.LossPct <= 25.0 {
			healthyPrefix++
			continue
		}
		if healthyPrefix >= 2 {
			consecBad := 0
			for j := i; j < len(windows); j++ {
				if windows[j].LossPct >= 80.0 {
					consecBad++
				} else {
					break
				}
			}
			if consecBad >= 3 || (consecBad >= 2 && i+consecBad == len(windows)) {
				return true, w.StartSec, true
			}
		}
		break
	}

	// Detect progressive shaping by comparing first third vs last third of windows.
	seg := len(windows) / 3
	if seg < 1 {
		seg = 1
	}
	earlyLoss, earlyRTT, earlyRTTCount := averageSegment(windows[:seg])
	lateLoss, lateRTT, lateRTTCount := averageSegment(windows[len(windows)-seg:])

	if lateLoss-earlyLoss >= 15.0 {
		return false, 0, true
	}
	if earlyRTTCount > 0 && lateRTTCount > 0 && lateRTT >= earlyRTT*2.5 && lateRTT-earlyRTT >= 40.0 {
		return false, 0, true
	}
	return false, 0, false
}

func averageSegment(seg []WindowStat) (avgLoss, avgRTT float64, rttCount int) {
	if len(seg) == 0 {
		return 0, 0, 0
	}
	for _, w := range seg {
		avgLoss += w.LossPct
		if w.Received > 0 {
			avgRTT += w.AvgRTTMs
			rttCount++
		}
	}
	avgLoss /= float64(len(seg))
	if rttCount > 0 {
		avgRTT /= float64(rttCount)
	}
	return avgLoss, avgRTT, rttCount
}

func computeRTTStats(rtts []float64) (avg, p95, jitter float64) {
	n := len(rtts)
	if n == 0 {
		return 0, 0, 0
	}
	sum := 0.0
	for _, v := range rtts {
		sum += v
	}
	avg = round1(sum / float64(n))

	if n > 1 {
		diffSum := 0.0
		for i := 1; i < n; i++ {
			diffSum += math.Abs(rtts[i] - rtts[i-1])
		}
		jitter = round1(diffSum / float64(n-1))
	}

	sorted := append([]float64(nil), rtts...)
	slices.Sort(sorted)
	idx := int(math.Ceil(0.95*float64(n))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= n {
		idx = n - 1
	}
	p95 = round1(sorted[idx])
	return avg, p95, jitter
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}
