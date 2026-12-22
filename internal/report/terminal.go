package report

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/ArhitektorCode/pathprobe/internal/probe"
	"github.com/ArhitektorCode/pathprobe/internal/probes/dns"
	"github.com/ArhitektorCode/pathprobe/internal/probes/pmtu"
	"github.com/ArhitektorCode/pathprobe/internal/probes/quic"
	"github.com/ArhitektorCode/pathprobe/internal/probes/sni"
	"github.com/ArhitektorCode/pathprobe/internal/probes/tcppayload"
	"github.com/ArhitektorCode/pathprobe/internal/probes/tls16k"
	"github.com/ArhitektorCode/pathprobe/internal/probes/udp"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
)

// TerminalOptions controls human-readable terminal rendering.
type TerminalOptions struct {
	Color   bool
	Verbose bool
	Top     int
	ShowAll bool
}

// ShouldUseColor determines whether ANSI colors should be emitted to w.
func ShouldUseColor(w io.Writer, noColorFlag bool) bool {
	if noColorFlag || os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// RenderDiagTerminal writes a human-readable diagnostic report to w.
func RenderDiagTerminal(w io.Writer, rep DiagReport, opts TerminalOptions) error {
	return renderProbeReportTerminal(
		w,
		"pathprobe diag",
		fmt.Sprintf("v%s | %s", rep.Version, rep.Timestamp.Format("2006-01-02 15:04:05 UTC")),
		rep.OverallStatus,
		rep.Results,
		rep.Verdict,
		opts,
	)
}

// RenderCheckTerminal writes a human-readable paired client-to-agent check report to w.
func RenderCheckTerminal(w io.Writer, rep CheckReport, opts TerminalOptions) error {
	return renderProbeReportTerminal(
		w,
		"pathprobe check",
		fmt.Sprintf("target %s | v%s | %s", sanitizeCell(rep.Target), rep.Version, rep.Timestamp.Format("2006-01-02 15:04:05 UTC")),
		rep.OverallStatus,
		rep.Results,
		rep.Verdict,
		opts,
	)
}

func renderProbeReportTerminal(
	w io.Writer,
	title, meta string,
	overall probe.Status,
	results []probe.Result,
	verdict Verdict,
	opts TerminalOptions,
) error {
	c := styler{color: opts.Color}

	if _, err := fmt.Fprintf(w, "%s  %s\n",
		c.wrap(ansiBold+ansiCyan, title),
		c.wrap(ansiDim, meta),
	); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, strings.Repeat("-", 78)); err != nil {
		return err
	}

	tbl := newTable("")
	tbl.addRow("PROBE", "STATUS", "TIME", "SUMMARY")
	for _, r := range results {
		tbl.addRow(
			r.Name,
			c.statusBadge(r.Status),
			fmt.Sprintf("%dms", r.DurationMs),
			sanitizeCell(r.Summary),
		)
	}
	if err := tbl.render(w); err != nil {
		return err
	}

	for _, r := range results {
		if !opts.Verbose && r.Status == probe.StatusOK {
			continue
		}
		if err := renderProbeDetails(w, r, c); err != nil {
			return err
		}
	}

	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "%s %s\n",
		c.wrap(ansiBold, "Verdict:"),
		c.wrap(statusColor(overall)+ansiBold, verdict.Headline),
	); err != nil {
		return err
	}
	for _, f := range verdict.Findings {
		if _, err := fmt.Fprintf(w, "  - %s\n", f); err != nil {
			return err
		}
	}
	if len(verdict.Recommendations) > 0 {
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "%s\n", c.wrap(ansiBold, "Recommendations:")); err != nil {
			return err
		}
		for _, rec := range verdict.Recommendations {
			if _, err := fmt.Fprintf(w, "  * %s\n", rec); err != nil {
				return err
			}
		}
	}
	return nil
}

func renderProbeDetails(w io.Writer, r probe.Result, c styler) error {
	switch d := r.Details.(type) {
	case tls16k.Details:
		if _, err := fmt.Fprintf(w, "\n%s\n", c.wrap(ansiBold, "Details: tls16k")); err != nil {
			return err
		}
		tbl := newTable("  ")
		tbl.addRow("TARGET", "OUTCOME", "TLS/ALPN", "BYTES", "TTFB", "16K/AFTER KB/s", "NOTE")
		for _, t := range d.Targets {
			tlsInfo := t.TLSVersion
			if t.ALPN != "" {
				tlsInfo += "/" + t.ALPN
			}
			if tlsInfo == "" {
				tlsInfo = "-"
			}
			note := ""
			if t.Cutoff16KDetected {
				note = "16KB CUTOFF"
			} else if t.Error != "" {
				note = truncate(t.Error, 48)
			}
			speeds := formatSpeedPair(t.First16KSpeedKBps, t.After16KSpeedKBps)
			tbl.addRow(
				sanitizeCell(t.Label),
				string(t.Outcome),
				tlsInfo,
				fmt.Sprintf("%d/%d", t.BytesRead, t.TargetBytes),
				fmt.Sprintf("%dms", t.TTFBMs),
				speeds,
				note,
			)
		}
		return tbl.render(w)

	case dns.Details:
		if _, err := fmt.Fprintf(w, "\n%s\n", c.wrap(ansiBold, "Details: dns")); err != nil {
			return err
		}
		tbl := newTable("  ")
		tbl.addRow("DOMAIN", "VERDICT", "SYSTEM DNS", "DoH", "LATENCY (sys/doh)")
		for _, dom := range d.Domains {
			sysVal := formatIPList(dom.SystemIPs, 2)
			if sysVal == "" {
				sysVal = truncate(dom.SystemError, 32)
			}
			dohVal := formatIPList(dom.DoHIPs, 2)
			if dohVal == "" {
				dohVal = truncate(dom.DoHError, 32)
			}
			tbl.addRow(
				sanitizeCell(dom.Domain),
				string(dom.Verdict),
				sysVal,
				dohVal,
				fmt.Sprintf("%dms / %dms", dom.SystemLatencyMs, dom.DoHLatencyMs),
			)
		}
		return tbl.render(w)

	case quic.Details:
		if _, err := fmt.Fprintf(w, "\n%s\n", c.wrap(ansiBold, "Details: quic")); err != nil {
			return err
		}
		tbl := newTable("  ")
		tbl.addRow("TARGET", "OUTCOME", "PROTO", "HTTP", "HANDSHAKE", "TOTAL", "NOTE")
		for _, t := range d.Targets {
			proto := t.Protocol
			if proto == "" {
				proto = "-"
			}
			tbl.addRow(
				sanitizeCell(t.Label),
				string(t.Outcome),
				proto,
				fmt.Sprintf("%d", t.HTTPStatus),
				fmt.Sprintf("%dms", t.HandshakeMs),
				fmt.Sprintf("%dms", t.TotalMs),
				truncate(t.Error, 48),
			)
		}
		return tbl.render(w)

	case pmtu.Details:
		if _, err := fmt.Fprintf(w, "\n%s\n", c.wrap(ansiBold, "Details: pmtu")); err != nil {
			return err
		}
		tbl := newTable("  ")
		tbl.addRow("MTU", "UDP PAYLOAD", "OUTCOME", "RTT")
		for _, step := range d.Steps {
			outcome := "ok"
			if !step.Passed {
				outcome = step.Note
				if outcome == "" {
					outcome = "dropped"
				}
			}
			rtt := "-"
			if step.Passed {
				rtt = fmt.Sprintf("%dms", step.RTTMs)
			}
			tbl.addRow(
				fmt.Sprintf("%d", step.MTU),
				fmt.Sprintf("%dB", step.PayloadSize),
				outcome,
				rtt,
			)
		}
		return tbl.render(w)

	case udp.Details:
		if _, err := fmt.Fprintf(w, "\n%s\n", c.wrap(ansiBold, "Details: udp (per-window timeline)")); err != nil {
			return err
		}
		tbl := newTable("  ")
		tbl.addRow("WINDOW", "RECV/SENT", "LOSS", "AVG RTT", "P95 RTT", "JITTER")
		for _, win := range d.Windows {
			avgStr, p95Str, jitStr := "-", "-", "-"
			if win.Received > 0 {
				avgStr = fmt.Sprintf("%.1fms", win.AvgRTTMs)
				p95Str = fmt.Sprintf("%.1fms", win.P95RTTMs)
				jitStr = fmt.Sprintf("%.1fms", win.JitterMs)
			}
			tbl.addRow(
				fmt.Sprintf("%.1fs", win.StartSec),
				fmt.Sprintf("%d/%d", win.Received, win.Sent),
				fmt.Sprintf("%.1f%%", win.LossPct),
				avgStr,
				p95Str,
				jitStr,
			)
		}
		return tbl.render(w)

	case tcppayload.Details:
		if _, err := fmt.Fprintf(w, "\n%s\n", c.wrap(ansiBold, "Details: tcppayload")); err != nil {
			return err
		}
		tbl := newTable("  ")
		tbl.addRow("TARGET", "OUTCOME", "TLS", "PIN", "BYTES", "TTFB", "16K/AFTER KB/s", "NOTE")
		pinStr := "unverified"
		if d.PinVerified {
			pinStr = "verified"
		}
		tlsInfo := d.TLSVersion
		if tlsInfo == "" {
			tlsInfo = "-"
		}
		speeds := formatSpeedPair(d.First16KSpeedKBps, d.After16KSpeedKBps)
		note := ""
		switch {
		case d.CutoffZone != "":
			note = d.CutoffZone + " CUTOFF"
		case d.Error != "":
			note = truncate(d.Error, 48)
		}
		tbl.addRow(
			sanitizeCell(d.Target),
			string(d.Outcome),
			tlsInfo,
			pinStr,
			fmt.Sprintf("%d/%d", d.BytesRead, d.TargetBytes),
			fmt.Sprintf("%dms", d.TTFBMs),
			speeds,
			note,
		)
		return tbl.render(w)
	}
	return nil
}

// RenderSNITerminal writes a ranked SNI scan table to w.
func RenderSNITerminal(w io.Writer, rep SNIReport, opts TerminalOptions) error {
	c := styler{color: opts.Color}
	sum := rep.Summary

	if _, err := fmt.Fprintf(w, "%s  %s\n",
		c.wrap(ansiBold+ansiCyan, "pathprobe sni"),
		c.wrap(ansiDim, fmt.Sprintf("v%s | scanned %d target(s) in %dms | %d suitable",
			rep.Version, sum.Scanned, sum.DurationMs, sum.Suitable)),
	); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, strings.Repeat("-", 96)); err != nil {
		return err
	}

	var rows []sni.Candidate
	for _, cand := range sum.Candidates {
		if !opts.ShowAll && !cand.Suitable {
			continue
		}
		rows = append(rows, cand)
	}
	if opts.Top > 0 && len(rows) > opts.Top && !opts.ShowAll {
		rows = rows[:opts.Top]
	}

	if len(rows) == 0 {
		_, err := fmt.Fprintf(w, "%s\n", c.wrap(ansiYellow, "No Reality-compatible SNI candidates found. Re-run with --all to inspect rejection reasons."))
		return err
	}

	tbl := newTable("")
	if opts.Verbose {
		tbl.addRow("#", "SCORE", "SNI", "HOST", "TLS/ALPN", "RTT", "PAYLOAD", "HTTP", "CERT", "ISSUER", "NOTE")
	} else {
		tbl.addRow("#", "SCORE", "SNI", "HOST", "TLS/ALPN", "RTT", "PAYLOAD", "HTTP", "CERT", "NOTE")
	}
	for i, cand := range rows {
		scoreStr := fmt.Sprintf("%d", cand.Score)
		if cand.Suitable {
			scoreStr = c.wrap(ansiGreen+ansiBold, scoreStr)
		} else {
			scoreStr = c.wrap(ansiRed, "FAIL")
		}

		sniName := cand.SNI
		if sniName == "" {
			sniName = "-"
		}
		tlsInfo := cand.TLSVersion
		if cand.ALPN != "" {
			tlsInfo += "/" + cand.ALPN
		}
		if tlsInfo == "" {
			tlsInfo = "-"
		}

		payloadStr := fmt.Sprintf("%s (%s)", cand.PayloadStatus, formatCompactBytes(cand.PayloadBytes))
		if cand.PayloadStatus == sni.PayloadSkipped {
			payloadStr = "-"
		}

		certStr := "-"
		if cand.CertValid {
			certStr = fmt.Sprintf("%dd", cand.CertDaysLeft)
		}

		httpStr := "-"
		if cand.HTTPStatus > 0 {
			httpStr = fmt.Sprintf("%d", cand.HTTPStatus)
		}

		note := buildCandidateNote(cand)
		if opts.Verbose {
			issuer := cand.CertIssuer
			if issuer == "" {
				issuer = "-"
			}
			tbl.addRow(
				fmt.Sprintf("%d", i+1),
				scoreStr,
				sanitizeCell(sniName),
				sanitizeCell(cand.DialHost),
				tlsInfo,
				fmt.Sprintf("%dms", cand.TotalRTTMs),
				payloadStr,
				httpStr,
				certStr,
				truncate(issuer, 24),
				note,
			)
		} else {
			tbl.addRow(
				fmt.Sprintf("%d", i+1),
				scoreStr,
				sanitizeCell(sniName),
				sanitizeCell(cand.DialHost),
				tlsInfo,
				fmt.Sprintf("%dms", cand.TotalRTTMs),
				payloadStr,
				httpStr,
				certStr,
				note,
			)
		}
	}
	return tbl.render(w)
}

func buildCandidateNote(cand sni.Candidate) string {
	switch {
	case cand.Cutoff16K:
		return "16KB cutoff detected"
	case cand.Error != "":
		return truncate(cand.Error, 44)
	case cand.TLSVersion != "" && cand.TLSVersion != "TLS 1.3":
		return "requires TLS 1.3"
	case cand.CertValid && cand.CertDaysLeft <= 0:
		return "certificate expires <24h"
	case cand.HTTPStatus >= 500:
		return fmt.Sprintf("server error HTTP %d", cand.HTTPStatus)
	case cand.CrossHostRedirect:
		return "cross-host redirect"
	case cand.PayloadStatus == sni.PayloadSmall && cand.PayloadBytes < 16*1024:
		return "<16KB (cutoff unverified)"
	case cand.PayloadStatus == sni.PayloadSmall:
		return "small page (<min-bytes)"
	case cand.DiscoveredFromIP:
		return "SAN discovered"
	default:
		return ""
	}
}

// ansiTable aligns columns using visible rune width so ANSI color codes never skew column spacing.
type ansiTable struct {
	indent string
	rows   [][]string
}

func newTable(indent string) *ansiTable {
	return &ansiTable{indent: indent}
}

func (t *ansiTable) addRow(cols ...string) {
	t.rows = append(t.rows, cols)
}

func (t *ansiTable) render(w io.Writer) error {
	if len(t.rows) == 0 {
		return nil
	}
	numCols := 0
	for _, r := range t.rows {
		if len(r) > numCols {
			numCols = len(r)
		}
	}
	widths := make([]int, numCols)
	for _, r := range t.rows {
		for i, cell := range r {
			if vw := visibleWidth(cell); vw > widths[i] {
				widths[i] = vw
			}
		}
	}

	var b strings.Builder
	for _, r := range t.rows {
		b.Reset()
		b.WriteString(t.indent)
		lastNonEmpty := len(r) - 1
		for lastNonEmpty > 0 && r[lastNonEmpty] == "" {
			lastNonEmpty--
		}
		for i := 0; i <= lastNonEmpty; i++ {
			cell := r[i]
			b.WriteString(cell)
			if i < lastNonEmpty {
				pad := widths[i] - visibleWidth(cell) + 2
				if pad < 2 {
					pad = 2
				}
				b.WriteString(strings.Repeat(" ", pad))
			}
		}
		b.WriteByte('\n')
		if _, err := io.WriteString(w, b.String()); err != nil {
			return err
		}
	}
	return nil
}

func visibleWidth(s string) int {
	width := 0
	inEscape := false
	for i := 0; i < len(s); {
		if s[i] == '\033' && i+1 < len(s) && s[i+1] == '[' {
			inEscape = true
			i += 2
			continue
		}
		if inEscape {
			if s[i] >= 0x40 && s[i] <= 0x7E {
				inEscape = false
			}
			i++
			continue
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		width++
		i += size
	}
	return width
}

type styler struct {
	color bool
}

func (s styler) wrap(code, text string) string {
	if !s.color || code == "" {
		return text
	}
	return code + text + ansiReset
}

func (s styler) statusBadge(st probe.Status) string {
	label := "[" + strings.ToUpper(string(st)) + "]"
	return s.wrap(statusColor(st)+ansiBold, label)
}

func statusColor(st probe.Status) string {
	switch st {
	case probe.StatusOK:
		return ansiGreen
	case probe.StatusWarn:
		return ansiYellow
	case probe.StatusFail:
		return ansiRed
	default:
		return ansiDim
	}
}

func formatCompactBytes(n int) string {
	if n >= 1024 {
		return fmt.Sprintf("%dKB", n/1024)
	}
	return fmt.Sprintf("%dB", n)
}

func formatSpeedPair(first, after float64) string {
	if first <= 0 && after <= 0 {
		return "-"
	}
	s1 := "-"
	if first > 0 {
		s1 = fmt.Sprintf("%.0f", first)
	}
	s2 := "-"
	if after > 0 {
		s2 = fmt.Sprintf("%.0f", after)
	}
	return s1 + "/" + s2
}

func formatIPList(ips []string, maxShow int) string {
	if len(ips) == 0 {
		return ""
	}
	if len(ips) <= maxShow {
		return strings.Join(ips, ", ")
	}
	return fmt.Sprintf("%s (+%d)", strings.Join(ips[:maxShow], ", "), len(ips)-maxShow)
}

func sanitizeCell(s string) string {
	r := strings.NewReplacer("\r", " ", "\n", " ", "\t", " ")
	return r.Replace(s)
}

func truncate(s string, maxRunes int) string {
	s = sanitizeCell(s)
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}
