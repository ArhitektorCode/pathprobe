package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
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

func TestBuildDiagReportVerdictScenarios(t *testing.T) {
	t.Run("all clean", func(t *testing.T) {
		rep := BuildDiagReport("0.1.0", []probe.Result{
			{Name: "tls16k", Status: probe.StatusOK, Metrics: map[string]any{"cutoff_16k": 0}},
			{Name: "dns", Status: probe.StatusOK},
			{Name: "quic", Status: probe.StatusOK},
		})
		if rep.OverallStatus != probe.StatusOK {
			t.Fatalf("OverallStatus = %q, want ok", rep.OverallStatus)
		}
		if !strings.Contains(rep.Verdict.Headline, "clean") {
			t.Fatalf("unexpected headline: %q", rep.Verdict.Headline)
		}
	})

	t.Run("quic blocked while tls clean", func(t *testing.T) {
		rep := BuildDiagReport("0.1.0", []probe.Result{
			{Name: "tls16k", Status: probe.StatusOK, Metrics: map[string]any{"cutoff_16k": 0}},
			{Name: "quic", Status: probe.StatusFail, Recommendations: []string{"use TCP"}},
		})
		if rep.OverallStatus != probe.StatusFail {
			t.Fatalf("OverallStatus = %q, want fail", rep.OverallStatus)
		}
		if !strings.Contains(rep.Verdict.Headline, "QUIC") {
			t.Fatalf("unexpected headline: %q", rep.Verdict.Headline)
		}
	})

	t.Run("only dns failed does not claim TCP/TLS is functional", func(t *testing.T) {
		rep := BuildDiagReport("0.1.0", []probe.Result{
			{Name: "dns", Status: probe.StatusFail},
		})
		if strings.Contains(rep.Verdict.Headline, "TCP/TLS") {
			t.Fatalf("headline should not claim TCP/TLS status when tls16k was not run: %q", rep.Verdict.Headline)
		}
	})

	t.Run("tls16k fail without cutoff still emits finding", func(t *testing.T) {
		rep := BuildDiagReport("0.1.0", []probe.Result{
			{Name: "tls16k", Status: probe.StatusFail, Metrics: map[string]any{"cutoff_16k": 0}},
		})
		if len(rep.Verdict.Findings) == 0 {
			t.Fatal("expected at least one finding when tls16k fails without 16KB cutoff")
		}
	})

	t.Run("16kb cutoff takes priority", func(t *testing.T) {
		rep := BuildDiagReport("0.1.0", []probe.Result{
			{Name: "tls16k", Status: probe.StatusFail, Metrics: map[string]any{"cutoff_16k": 2}},
			{Name: "quic", Status: probe.StatusOK},
		})
		if !strings.Contains(rep.Verdict.Headline, "16-32KB") {
			t.Fatalf("unexpected headline: %q", rep.Verdict.Headline)
		}
	})
}

func stripANSI(s string) string {
	var b strings.Builder
	inEscape := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\033' && i+1 < len(s) && s[i+1] == '[' {
			inEscape = true
			i++
			continue
		}
		if inEscape {
			if s[i] >= 0x40 && s[i] <= 0x7E {
				inEscape = false
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestRenderTerminalVerboseColorDetailsAndJSON(t *testing.T) {
	rep := BuildDiagReport("0.1.0", []probe.Result{
		{
			Name:       "tls16k",
			Status:     probe.StatusOK,
			Summary:    "all passed",
			DurationMs: 120,
			Details: tls16k.Details{
				Targets: []tls16k.TargetReport{
					{Label: "t1", Outcome: tls16k.OutcomeOK, TLSVersion: "TLS 1.3", ALPN: "h2", BytesRead: 65536, TargetBytes: 65536, TTFBMs: 40, First16KSpeedKBps: 500, After16KSpeedKBps: 450},
				},
			},
		},
		{
			Name:       "dns",
			Status:     probe.StatusWarn,
			Summary:    "divergent",
			DurationMs: 50,
			Details: dns.Details{
				Domains: []dns.DomainReport{
					{Domain: "google.com", Verdict: dns.VerdictExactMatch, SystemIPs: []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"}, DoHIPs: []string{"1.1.1.1"}, SystemLatencyMs: 10, DoHLatencyMs: 20},
				},
			},
		},
		{
			Name:       "quic",
			Status:     probe.StatusFail,
			Summary:    "blocked",
			DurationMs: 300,
			Details: quic.Details{
				Targets: []quic.TargetReport{
					{Label: "q1", Outcome: quic.OutcomeHandshakeFailed, TotalMs: 300, Error: "таймаут\tсоединения\nпо UDP"},
				},
			},
		},
	})

	var colorBuf, plainBuf bytes.Buffer
	if err := RenderDiagTerminal(&colorBuf, rep, TerminalOptions{Color: true, Verbose: true}); err != nil {
		t.Fatalf("RenderDiagTerminal(color): %v", err)
	}
	if err := RenderDiagTerminal(&plainBuf, rep, TerminalOptions{Color: false, Verbose: true}); err != nil {
		t.Fatalf("RenderDiagTerminal(plain): %v", err)
	}
	if stripANSI(colorBuf.String()) != plainBuf.String() {
		t.Fatalf("color alignment diverged from plain output:\n---COLOR STRIPPED---\n%s\n---PLAIN---\n%s",
			stripANSI(colorBuf.String()), plainBuf.String())
	}
	out := plainBuf.String()
	if !strings.Contains(out, "Details: tls16k") || !strings.Contains(out, "Details: dns") || !strings.Contains(out, "Details: quic") {
		t.Fatalf("missing probe detail sections:\n%s", out)
	}
	if !strings.Contains(out, "(+1)") {
		t.Fatalf("expected compact IP list formatting, got:\n%s", out)
	}

	var jsonBuf bytes.Buffer
	if err := WriteJSON(&jsonBuf, rep); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var decoded DiagReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("JSON roundtrip failed: %v", err)
	}
	if decoded.OverallStatus != probe.StatusFail {
		t.Fatalf("decoded status = %q, want fail", decoded.OverallStatus)
	}
}

func TestRenderSNITerminalEmptyShowAllVerboseAndUTF8Truncate(t *testing.T) {
	emptyRep := BuildSNIReport("0.1.0", sni.ScanSummary{
		Scanned: 1, Suitable: 0,
		Candidates: []sni.Candidate{
			{SNI: "bad.test", DialHost: "1.2.3.4", Suitable: false, TLSVersion: "TLS 1.3", CertValid: true, CertDaysLeft: 0, HTTPStatus: 503, PayloadStatus: sni.PayloadSmall, PayloadBytes: 512},
		},
	})

	var emptyBuf bytes.Buffer
	if err := RenderSNITerminal(&emptyBuf, emptyRep, TerminalOptions{Top: 10}); err != nil {
		t.Fatalf("RenderSNITerminal(empty): %v", err)
	}
	if !strings.Contains(emptyBuf.String(), "No Reality-compatible") {
		t.Fatalf("expected empty notice, got:\n%s", emptyBuf.String())
	}

	var allColorBuf, allPlainBuf bytes.Buffer
	if err := RenderSNITerminal(&allColorBuf, emptyRep, TerminalOptions{ShowAll: true, Verbose: true, Color: true}); err != nil {
		t.Fatalf("RenderSNITerminal(all color): %v", err)
	}
	if err := RenderSNITerminal(&allPlainBuf, emptyRep, TerminalOptions{ShowAll: true, Verbose: true, Color: false}); err != nil {
		t.Fatalf("RenderSNITerminal(all plain): %v", err)
	}
	if stripANSI(allColorBuf.String()) != allPlainBuf.String() {
		t.Fatalf("SNI color alignment diverged from plain output:\n---COLOR STRIPPED---\n%s\n---PLAIN---\n%s",
			stripANSI(allColorBuf.String()), allPlainBuf.String())
	}
	allOut := allPlainBuf.String()
	if !strings.Contains(allOut, "512B") || !strings.Contains(allOut, "certificate expires <24h") {
		t.Fatalf("expected byte formatting and cert expiry note, got:\n%s", allOut)
	}

	cyrillic := "Удаленный хост принудительно разорвал\tсуществующее\nподключение"
	tr := truncate(cyrillic, 20)
	if !utf8.ValidString(tr) {
		t.Fatalf("truncate produced invalid UTF-8: %q", tr)
	}
	if strings.ContainsAny(tr, "\t\n\r") {
		t.Fatalf("truncate left control whitespace: %q", tr)
	}
}

func TestBuildCheckReportVerdictAndRenderers(t *testing.T) {
	t.Run("all clean recommends exact WG MTU", func(t *testing.T) {
		rep := BuildCheckReport("0.2.0", "1.2.3.4:47900", []probe.Result{
			{Name: "pmtu", Status: probe.StatusOK, Metrics: map[string]any{"path_mtu": 1500, "suggested_wg_mtu": 1440, "suggested_mss": 1460}},
			{Name: "udp", Status: probe.StatusOK, Metrics: map[string]any{"loss_pct": 0.0}},
			{Name: "tcppayload", Status: probe.StatusOK, Metrics: map[string]any{"cutoff_zone": ""}},
		})
		if rep.OverallStatus != probe.StatusOK {
			t.Fatalf("OverallStatus = %q, want ok", rep.OverallStatus)
		}
		joined := strings.Join(rep.Verdict.Recommendations, "\n")
		if !strings.Contains(joined, "MTU=1440") {
			t.Fatalf("expected WireGuard MTU recommendation, got %q", joined)
		}
	})

	t.Run("delayed UDP cutoff with clean TCP recommends Reality/XHTTP", func(t *testing.T) {
		rep := BuildCheckReport("0.2.0", "1.2.3.4:47900", []probe.Result{
			{Name: "udp", Status: probe.StatusFail, Metrics: map[string]any{"delayed_drop": true}},
			{Name: "tcppayload", Status: probe.StatusOK, Metrics: map[string]any{"cutoff_zone": ""}},
		})
		if !strings.Contains(rep.Verdict.Headline, "delayed cutoff") {
			t.Fatalf("unexpected headline: %q", rep.Verdict.Headline)
		}
		joined := strings.Join(rep.Verdict.Recommendations, "\n")
		if !strings.Contains(joined, "VLESS+Reality") {
			t.Fatalf("expected TCP fallback recommendation, got %q", joined)
		}
	})

	t.Run("single UDP fail does not claim TCP is clean", func(t *testing.T) {
		rep := BuildCheckReport("0.2.0", "1.2.3.4:47900", []probe.Result{
			{Name: "udp", Status: probe.StatusFail, Metrics: map[string]any{"delayed_drop": true}},
		})
		if strings.Contains(rep.Verdict.Headline, "TCP") {
			t.Fatalf("headline should not claim TCP status when tcppayload was not run: %q", rep.Verdict.Headline)
		}
	})

	t.Run("pmtu fail with measured low MTU does not claim UDP unreachable", func(t *testing.T) {
		rep := BuildCheckReport("0.2.0", "1.2.3.4:47900", []probe.Result{
			{Name: "pmtu", Status: probe.StatusFail, Metrics: map[string]any{"path_mtu": 1100, "suggested_wg_mtu": 1040, "suggested_mss": 1060}},
		})
		joined := strings.Join(rep.Verdict.Findings, "\n")
		if strings.Contains(joined, "did not reach") {
			t.Fatalf("finding wrongly claimed UDP unreachable when PathMTU=1100: %q", joined)
		}
		if !strings.Contains(joined, "1100") {
			t.Fatalf("expected measured low MTU in finding, got %q", joined)
		}
	})

	t.Run("render check terminal color/plain alignment and markdown", func(t *testing.T) {
		rep := BuildCheckReport("0.2.0", "vps.test:47900", []probe.Result{
			{
				Name: "pmtu", Status: probe.StatusWarn, Summary: "Path MTU 1380B", DurationMs: 220,
				Metrics: map[string]any{"path_mtu": 1380, "suggested_wg_mtu": 1320, "suggested_mss": 1340},
				Details: pmtu.Details{
					Target: "vps.test:47900", PathMTU: 1380, SuggestedWireGuardMTU: 1320, SuggestedTCPMSS: 1340,
					Steps: []pmtu.Step{
						{MTU: 1500, PayloadSize: 1472, Passed: false, Note: "timeout"},
						{MTU: 1380, PayloadSize: 1352, Passed: true, RTTMs: 24},
					},
				},
			},
			{
				Name: "udp", Status: probe.StatusOK, Summary: "0% loss", DurationMs: 1200,
				Details: udp.Details{
					Target: "vps.test:47900", Sent: 10, Received: 10, LossPct: 0, AvgRTTMs: 21.0,
					Windows: []udp.WindowStat{
						{Index: 0, StartSec: 0, Sent: 10, Received: 10, LossPct: 0, AvgRTTMs: 21.0, P95RTTMs: 25.0, JitterMs: 1.5},
					},
				},
			},
			{
				Name: "tcppayload", Status: probe.StatusOK, Summary: "256KB clean | no cutoff", DurationMs: 310,
				Details: tcppayload.Details{
					Target: "vps.test:47900", Outcome: tcppayload.OutcomeOK, TLSVersion: "TLS 1.3", PinVerified: true,
					BytesRead: 262144, TargetBytes: 262144, TTFBMs: 42, After16KSpeedKBps: 500,
				},
			},
		})

		var colorBuf, plainBuf, mdBuf bytes.Buffer
		if err := RenderCheckTerminal(&colorBuf, rep, TerminalOptions{Color: true, Verbose: true}); err != nil {
			t.Fatalf("RenderCheckTerminal(color): %v", err)
		}
		if err := RenderCheckTerminal(&plainBuf, rep, TerminalOptions{Color: false, Verbose: true}); err != nil {
			t.Fatalf("RenderCheckTerminal(plain): %v", err)
		}
		if stripANSI(colorBuf.String()) != plainBuf.String() {
			t.Fatalf("check color alignment diverged:\n---COLOR---\n%s\n---PLAIN---\n%s", stripANSI(colorBuf.String()), plainBuf.String())
		}
		plain := plainBuf.String()
		for _, want := range []string{"Details: pmtu", "Details: udp", "Details: tcppayload", "1380", "-/500"} {
			if !strings.Contains(plain, want) {
				t.Fatalf("missing %q in check terminal output:\n%s", want, plain)
			}
		}

		if err := RenderCheckMarkdown(&mdBuf, rep, TerminalOptions{Verbose: true}); err != nil {
			t.Fatalf("RenderCheckMarkdown: %v", err)
		}
		md := mdBuf.String()
		for _, want := range []string{"## pathprobe check", "| Probe | Status | Time | Summary |", "#### Details: `pmtu`", "#### Details: `udp`", "#### Details: `tcppayload`", `256KB clean \| no cutoff`} {
			if !strings.Contains(md, want) {
				t.Fatalf("missing %q in markdown output:\n%s", want, md)
			}
		}
	})

	t.Run("diag and sni markdown renderers", func(t *testing.T) {
		diagRep := BuildDiagReport("0.2.0", []probe.Result{
			{Name: "tls16k", Status: probe.StatusOK, Summary: "ok", DurationMs: 100},
		})
		var diagMD bytes.Buffer
		if err := RenderDiagMarkdown(&diagMD, diagRep, TerminalOptions{}); err != nil {
			t.Fatalf("RenderDiagMarkdown: %v", err)
		}
		if !strings.Contains(diagMD.String(), "## pathprobe diag") {
			t.Fatalf("unexpected diag markdown:\n%s", diagMD.String())
		}

		sniRep := BuildSNIReport("0.2.0", sni.ScanSummary{
			Scanned: 1, Suitable: 1, DurationMs: 50,
			Candidates: []sni.Candidate{
				{SNI: "good.test", DialHost: "1.2.3.4", Suitable: true, Score: 95, TLSVersion: "TLS 1.3", ALPN: "h2", HTTPStatus: 200, CertValid: true, CertDaysLeft: 60, PayloadStatus: sni.PayloadOK, PayloadBytes: 65536},
			},
		})
		var sniMD bytes.Buffer
		if err := RenderSNIMarkdown(&sniMD, sniRep, TerminalOptions{Top: 10}); err != nil {
			t.Fatalf("RenderSNIMarkdown: %v", err)
		}
		if !strings.Contains(sniMD.String(), "| 1 | **95** | `good.test` |") {
			t.Fatalf("unexpected sni markdown:\n%s", sniMD.String())
		}
	})
}
