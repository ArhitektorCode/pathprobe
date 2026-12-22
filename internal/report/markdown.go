package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/ArhitektorCode/pathprobe/internal/probe"
	"github.com/ArhitektorCode/pathprobe/internal/probes/dns"
	"github.com/ArhitektorCode/pathprobe/internal/probes/pmtu"
	"github.com/ArhitektorCode/pathprobe/internal/probes/quic"
	"github.com/ArhitektorCode/pathprobe/internal/probes/sni"
	"github.com/ArhitektorCode/pathprobe/internal/probes/tcppayload"
	"github.com/ArhitektorCode/pathprobe/internal/probes/tls16k"
	"github.com/ArhitektorCode/pathprobe/internal/probes/udp"
)

// RenderDiagMarkdown writes a GitHub-Flavored Markdown diagnostic report to w.
func RenderDiagMarkdown(w io.Writer, rep DiagReport, opts TerminalOptions) error {
	return renderProbeReportMarkdown(
		w,
		"pathprobe diag",
		fmt.Sprintf("v%s · %s", rep.Version, rep.Timestamp.Format("2006-01-02 15:04:05 UTC")),
		rep.OverallStatus,
		rep.Results,
		rep.Verdict,
		opts,
	)
}

// RenderCheckMarkdown writes a GitHub-Flavored Markdown paired check report to w.
func RenderCheckMarkdown(w io.Writer, rep CheckReport, opts TerminalOptions) error {
	return renderProbeReportMarkdown(
		w,
		fmt.Sprintf("pathprobe check (%s)", escapeMDCell(rep.Target)),
		fmt.Sprintf("v%s · %s", rep.Version, rep.Timestamp.Format("2006-01-02 15:04:05 UTC")),
		rep.OverallStatus,
		rep.Results,
		rep.Verdict,
		opts,
	)
}

func renderProbeReportMarkdown(
	w io.Writer,
	title, meta string,
	overall probe.Status,
	results []probe.Result,
	verdict Verdict,
	opts TerminalOptions,
) error {
	if _, err := fmt.Fprintf(w, "## %s\n\n_%s_\n\n", title, meta); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| Probe | Status | Time | Summary |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| --- | --- | ---: | --- |"); err != nil {
		return err
	}
	for _, r := range results {
		if _, err := fmt.Fprintf(w, "| `%s` | **%s** | %dms | %s |\n",
			escapeMDCell(r.Name),
			strings.ToUpper(string(r.Status)),
			r.DurationMs,
			escapeMDCell(r.Summary),
		); err != nil {
			return err
		}
	}

	for _, r := range results {
		if !opts.Verbose && r.Status == probe.StatusOK {
			continue
		}
		if err := renderProbeDetailsMarkdown(w, r); err != nil {
			return err
		}
	}

	if _, err := fmt.Fprintf(w, "\n### Verdict (`%s`): %s\n", strings.ToUpper(string(overall)), verdict.Headline); err != nil {
		return err
	}
	if len(verdict.Findings) > 0 {
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		for _, f := range verdict.Findings {
			if _, err := fmt.Fprintf(w, "- %s\n", f); err != nil {
				return err
			}
		}
	}
	if len(verdict.Recommendations) > 0 {
		if _, err := fmt.Fprintln(w, "\n#### Recommendations"); err != nil {
			return err
		}
		for _, rec := range verdict.Recommendations {
			if _, err := fmt.Fprintf(w, "- %s\n", rec); err != nil {
				return err
			}
		}
	}
	return nil
}

func renderProbeDetailsMarkdown(w io.Writer, r probe.Result) error {
	switch d := r.Details.(type) {
	case tls16k.Details:
		if _, err := fmt.Fprintln(w, "\n#### Details: `tls16k`\n\n| Target | Outcome | TLS/ALPN | Bytes | TTFB | 16K/After KB/s | Note |\n| --- | --- | --- | ---: | ---: | ---: | --- |"); err != nil {
			return err
		}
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
				note = truncate(t.Error, 64)
			}
			if _, err := fmt.Fprintf(w, "| %s | `%s` | %s | %d/%d | %dms | %s | %s |\n",
				escapeMDCell(t.Label),
				escapeMDCell(string(t.Outcome)),
				escapeMDCell(tlsInfo),
				t.BytesRead, t.TargetBytes,
				t.TTFBMs,
				formatSpeedPair(t.First16KSpeedKBps, t.After16KSpeedKBps),
				escapeMDCell(note),
			); err != nil {
				return err
			}
		}

	case dns.Details:
		if _, err := fmt.Fprintln(w, "\n#### Details: `dns`\n\n| Domain | Verdict | System DNS | DoH | Latency (sys/doh) |\n| --- | --- | --- | --- | ---: |"); err != nil {
			return err
		}
		for _, dom := range d.Domains {
			sysVal := formatIPList(dom.SystemIPs, 2)
			if sysVal == "" {
				sysVal = truncate(dom.SystemError, 48)
			}
			dohVal := formatIPList(dom.DoHIPs, 2)
			if dohVal == "" {
				dohVal = truncate(dom.DoHError, 48)
			}
			if _, err := fmt.Fprintf(w, "| `%s` | `%s` | %s | %s | %dms / %dms |\n",
				escapeMDCell(dom.Domain),
				escapeMDCell(string(dom.Verdict)),
				escapeMDCell(sysVal),
				escapeMDCell(dohVal),
				dom.SystemLatencyMs, dom.DoHLatencyMs,
			); err != nil {
				return err
			}
		}

	case quic.Details:
		if _, err := fmt.Fprintln(w, "\n#### Details: `quic`\n\n| Target | Outcome | Proto | HTTP | Handshake | Total | Note |\n| --- | --- | --- | ---: | ---: | ---: | --- |"); err != nil {
			return err
		}
		for _, t := range d.Targets {
			proto := t.Protocol
			if proto == "" {
				proto = "-"
			}
			if _, err := fmt.Fprintf(w, "| %s | `%s` | %s | %d | %dms | %dms | %s |\n",
				escapeMDCell(t.Label),
				escapeMDCell(string(t.Outcome)),
				escapeMDCell(proto),
				t.HTTPStatus,
				t.HandshakeMs,
				t.TotalMs,
				escapeMDCell(truncate(t.Error, 64)),
			); err != nil {
				return err
			}
		}

	case pmtu.Details:
		if _, err := fmt.Fprintln(w, "\n#### Details: `pmtu`\n\n| MTU | UDP Payload | Outcome | RTT |\n| ---: | ---: | --- | ---: |"); err != nil {
			return err
		}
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
			if _, err := fmt.Fprintf(w, "| %d | %dB | `%s` | %s |\n",
				step.MTU, step.PayloadSize, escapeMDCell(outcome), rtt,
			); err != nil {
				return err
			}
		}

	case udp.Details:
		if _, err := fmt.Fprintln(w, "\n#### Details: `udp`\n\n| Window | Recv/Sent | Loss | Avg RTT | P95 RTT | Jitter |\n| ---: | ---: | ---: | ---: | ---: | ---: |"); err != nil {
			return err
		}
		for _, win := range d.Windows {
			avgStr, p95Str, jitStr := "-", "-", "-"
			if win.Received > 0 {
				avgStr = fmt.Sprintf("%.1fms", win.AvgRTTMs)
				p95Str = fmt.Sprintf("%.1fms", win.P95RTTMs)
				jitStr = fmt.Sprintf("%.1fms", win.JitterMs)
			}
			if _, err := fmt.Fprintf(w, "| %.1fs | %d/%d | %.1f%% | %s | %s | %s |\n",
				win.StartSec, win.Received, win.Sent, win.LossPct, avgStr, p95Str, jitStr,
			); err != nil {
				return err
			}
		}

	case tcppayload.Details:
		if _, err := fmt.Fprintln(w, "\n#### Details: `tcppayload`\n\n| Target | Outcome | TLS | Pin | Bytes | TTFB | 16K/After KB/s | Note |\n| --- | --- | --- | --- | ---: | ---: | ---: | --- |"); err != nil {
			return err
		}
		pinStr := "unverified"
		if d.PinVerified {
			pinStr = "verified"
		}
		tlsInfo := d.TLSVersion
		if tlsInfo == "" {
			tlsInfo = "-"
		}
		note := ""
		switch {
		case d.CutoffZone != "":
			note = d.CutoffZone + " CUTOFF"
		case d.Error != "":
			note = truncate(d.Error, 64)
		}
		if _, err := fmt.Fprintf(w, "| `%s` | `%s` | %s | %s | %d/%d | %dms | %s | %s |\n",
			escapeMDCell(d.Target),
			escapeMDCell(string(d.Outcome)),
			escapeMDCell(tlsInfo),
			pinStr,
			d.BytesRead, d.TargetBytes,
			d.TTFBMs,
			formatSpeedPair(d.First16KSpeedKBps, d.After16KSpeedKBps),
			escapeMDCell(note),
		); err != nil {
			return err
		}
	}
	return nil
}

// RenderSNIMarkdown writes a GitHub-Flavored Markdown SNI scan table to w.
func RenderSNIMarkdown(w io.Writer, rep SNIReport, opts TerminalOptions) error {
	sum := rep.Summary
	if _, err := fmt.Fprintf(w, "## pathprobe sni\n\n_v%s · scanned %d target(s) in %dms · %d suitable_\n\n",
		rep.Version, sum.Scanned, sum.DurationMs, sum.Suitable,
	); err != nil {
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
		_, err := fmt.Fprintln(w, "_No Reality-compatible SNI candidates found. Re-run with `--all` to inspect rejection reasons._")
		return err
	}

	if _, err := fmt.Fprintln(w, "| # | Score | SNI | Host | TLS/ALPN | RTT | Payload | HTTP | Cert | Note |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| ---: | ---: | --- | --- | --- | ---: | --- | ---: | ---: | --- |"); err != nil {
		return err
	}

	for i, cand := range rows {
		scoreStr := fmt.Sprintf("**%d**", cand.Score)
		if !cand.Suitable {
			scoreStr = "FAIL"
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

		if _, err := fmt.Fprintf(w, "| %d | %s | `%s` | `%s` | %s | %dms | %s | %s | %s | %s |\n",
			i+1,
			scoreStr,
			escapeMDCell(sniName),
			escapeMDCell(cand.DialHost),
			escapeMDCell(tlsInfo),
			cand.TotalRTTMs,
			escapeMDCell(payloadStr),
			httpStr,
			certStr,
			escapeMDCell(buildCandidateNote(cand)),
		); err != nil {
			return err
		}
	}
	return nil
}

func escapeMDCell(s string) string {
	s = sanitizeCell(s)
	return strings.ReplaceAll(s, "|", `\|`)
}
