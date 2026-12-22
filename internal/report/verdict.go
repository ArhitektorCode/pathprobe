package report

import (
	"fmt"
	"slices"
	"time"

	"github.com/ArhitektorCode/pathprobe/internal/probe"
	"github.com/ArhitektorCode/pathprobe/internal/probes/sni"
)

// Verdict summarizes cross-probe findings and concrete next steps.
type Verdict struct {
	Headline        string   `json:"headline"`
	Findings        []string `json:"findings,omitempty"`
	Recommendations []string `json:"recommendations,omitempty"`
}

// DiagReport is the top-level report produced by the diag command.
type DiagReport struct {
	Timestamp     time.Time      `json:"timestamp"`
	Version       string         `json:"version"`
	OverallStatus probe.Status   `json:"overall_status"`
	Results       []probe.Result `json:"results"`
	Verdict       Verdict        `json:"verdict"`
}

// CheckReport is the top-level report produced by the paired check command.
type CheckReport struct {
	Timestamp     time.Time      `json:"timestamp"`
	Version       string         `json:"version"`
	Target        string         `json:"target"`
	OverallStatus probe.Status   `json:"overall_status"`
	Results       []probe.Result `json:"results"`
	Verdict       Verdict        `json:"verdict"`
}

// SNIReport is the top-level report produced by the sni command.
type SNIReport struct {
	Timestamp time.Time       `json:"timestamp"`
	Version   string          `json:"version"`
	Summary   sni.ScanSummary `json:"summary"`
}

// BuildDiagReport aggregates individual probe results into a structured diagnostic report.
func BuildDiagReport(version string, results []probe.Result) DiagReport {
	overall := probe.WorstStatus(results)
	verdict := buildVerdict(results)
	return DiagReport{
		Timestamp:     time.Now().UTC(),
		Version:       version,
		OverallStatus: overall,
		Results:       results,
		Verdict:       verdict,
	}
}

// BuildCheckReport aggregates paired client-to-agent probe results into a structured report.
func BuildCheckReport(version, target string, results []probe.Result) CheckReport {
	overall := probe.WorstStatus(results)
	verdict := buildCheckVerdict(results)
	return CheckReport{
		Timestamp:     time.Now().UTC(),
		Version:       version,
		Target:        target,
		OverallStatus: overall,
		Results:       results,
		Verdict:       verdict,
	}
}

// BuildSNIReport wraps an SNI scan summary with standard report metadata.
func BuildSNIReport(version string, summary sni.ScanSummary) SNIReport {
	return SNIReport{
		Timestamp: time.Now().UTC(),
		Version:   version,
		Summary:   summary,
	}
}

func buildVerdict(results []probe.Result) Verdict {
	byName := make(map[string]probe.Result, len(results))
	var recs []string
	var findings []string

	for _, r := range results {
		byName[r.Name] = r
		for _, rec := range r.Recommendations {
			if !slices.Contains(recs, rec) {
				recs = append(recs, rec)
			}
		}
	}

	tlsRes, hasTLS := byName["tls16k"]
	dnsRes, hasDNS := byName["dns"]
	quicRes, hasQUIC := byName["quic"]

	if hasTLS {
		if v, ok := tlsRes.Metrics["cutoff_16k"].(int); ok && v > 0 {
			findings = append(findings, "TLS payload cutoff (~16-32KB) observed; stateful DPI/middlebox interference is likely.")
		} else {
			switch tlsRes.Status {
			case probe.StatusOK:
				findings = append(findings, "HTTPS/TLS streams transfer cleanly past the 16-32KB boundary.")
			case probe.StatusWarn:
				findings = append(findings, "Some HTTPS/TLS targets failed or returned shorter payloads than expected.")
			case probe.StatusFail:
				findings = append(findings, "HTTPS/TLS connectivity failed across tested targets.")
			}
		}
	}
	if hasDNS {
		switch dnsRes.Status {
		case probe.StatusFail:
			findings = append(findings, "System DNS shows spoofing, sinkholing, or resolution failures compared to DoH.")
		case probe.StatusWarn:
			findings = append(findings, "DNS comparison produced warnings; inspect per-domain verdicts.")
		case probe.StatusOK:
			findings = append(findings, "System DNS responses align with encrypted DoH reference queries.")
		}
	}
	if hasQUIC {
		switch quicRes.Status {
		case probe.StatusFail:
			findings = append(findings, "QUIC / UDP:443 is blocked or severely impaired on this network.")
		case probe.StatusWarn:
			findings = append(findings, "QUIC / UDP:443 works only partially across tested endpoints.")
		case probe.StatusOK:
			findings = append(findings, "QUIC / HTTP/3 over UDP:443 is reachable without blocking.")
		}
	}

	headline := selectHeadline(results, byName)
	return Verdict{
		Headline:        headline,
		Findings:        findings,
		Recommendations: recs,
	}
}

func selectHeadline(results []probe.Result, byName map[string]probe.Result) string {
	overall := probe.WorstStatus(results)
	if overall == probe.StatusOK {
		return "Network path looks clean across all executed checks."
	}
	if overall == probe.StatusSkip {
		return "No diagnostic checks were executed."
	}

	tlsRes, hasTLS := byName["tls16k"]
	quicRes, hasQUIC := byName["quic"]
	dnsRes, hasDNS := byName["dns"]

	if hasTLS {
		if cutoff, ok := tlsRes.Metrics["cutoff_16k"].(int); ok && cutoff > 0 {
			return "Stateful TLS interference detected (~16-32KB cutoff)."
		}
	}
	if hasDNS && dnsRes.Status == probe.StatusFail {
		if hasTLS && tlsRes.Status == probe.StatusOK {
			return "DNS interference detected while TCP/TLS connectivity remains functional."
		}
		if !hasTLS && (!hasQUIC || quicRes.Status == probe.StatusOK) {
			return "DNS interference or resolution failure detected."
		}
	}
	if hasQUIC && quicRes.Status == probe.StatusFail && hasTLS && tlsRes.Status == probe.StatusOK {
		return "TCP/TLS path is clean, but QUIC/UDP:443 is blocked or degraded."
	}
	if overall == probe.StatusFail {
		return "Significant network restrictions or connectivity failures detected."
	}
	return "Partial degradation detected; review warnings below."
}

func buildCheckVerdict(results []probe.Result) Verdict {
	byName := make(map[string]probe.Result, len(results))
	var recs []string
	var findings []string

	addRec := func(rec string) {
		if rec != "" && !slices.Contains(recs, rec) {
			recs = append(recs, rec)
		}
	}

	for _, r := range results {
		byName[r.Name] = r
		for _, rec := range r.Recommendations {
			addRec(rec)
		}
	}

	pmtuRes, hasPMTU := byName["pmtu"]
	udpRes, hasUDP := byName["udp"]
	tcpRes, hasTCP := byName["tcppayload"]

	wgMTU, _ := metricInt(pmtuRes.Metrics, "suggested_wg_mtu")
	pathMTU, _ := metricInt(pmtuRes.Metrics, "path_mtu")
	tcpMSS, _ := metricInt(pmtuRes.Metrics, "suggested_mss")
	udpDelayed, _ := metricBool(udpRes.Metrics, "delayed_drop")
	udpShaping, _ := metricBool(udpRes.Metrics, "shaping")
	cutoffZone, _ := metricString(tcpRes.Metrics, "cutoff_zone")
	tcpCutoff16K := cutoffZone == "16-32KB"
	tcpCutoff64K := cutoffZone == "64KB"

	if hasPMTU {
		switch pmtuRes.Status {
		case probe.StatusOK:
			findings = append(findings, fmt.Sprintf("UDP Path MTU is %d bytes (WireGuard MTU %d, TCP MSS %d).", pathMTU, wgMTU, tcpMSS))
		case probe.StatusWarn:
			if pathMTU > 0 {
				findings = append(findings, fmt.Sprintf("Reduced Path MTU of %d bytes detected (use WireGuard MTU %d, TCP MSS %d).", pathMTU, wgMTU, tcpMSS))
			} else {
				findings = append(findings, "Path MTU measurement completed with warnings.")
			}
		case probe.StatusFail:
			if pathMTU > 0 {
				findings = append(findings, fmt.Sprintf("Critically low UDP Path MTU of %d bytes detected (WireGuard MTU %d, TCP MSS %d).", pathMTU, wgMTU, tcpMSS))
			} else {
				findings = append(findings, "UDP Path MTU discovery failed; UDP packets did not reach the agent.")
			}
		}
	}

	if hasUDP {
		switch {
		case udpDelayed:
			findings = append(findings, "UDP passes initially then cuts off after a few seconds (stateful UDP DPI pattern).")
		case udpRes.Status == probe.StatusFail:
			findings = append(findings, "UDP transport to the target host is blocked or suffers severe packet loss.")
		case udpShaping:
			findings = append(findings, "UDP latency or packet loss degraded over time (progressive shaping).")
		case udpRes.Status == probe.StatusWarn:
			findings = append(findings, "UDP stream works with moderate packet loss or jitter.")
		case udpRes.Status == probe.StatusOK:
			findings = append(findings, "UDP stream remained stable over the full measurement window.")
		}
	}

	if hasTCP {
		switch {
		case tcpCutoff16K:
			findings = append(findings, "TCP/TLS stream to the target host cut off in the 16-32KB DPI window.")
		case tcpCutoff64K:
			findings = append(findings, "TCP/TLS stream to the target host cut off around 64KB.")
		case tcpRes.Status == probe.StatusFail:
			findings = append(findings, "TCP/TLS payload transfer to the target host failed.")
		case tcpRes.Status == probe.StatusWarn:
			findings = append(findings, "TCP/TLS payload transfer completed with speed degradation or warnings.")
		case tcpRes.Status == probe.StatusOK:
			findings = append(findings, "TCP/TLS payload stream completed cleanly without cutoff.")
		}
	}

	// Cross-probe transport guidance.
	if hasUDP && udpRes.Status == probe.StatusFail && hasTCP && tcpRes.Status == probe.StatusOK {
		addRec("Prefer TCP-based transports (VLESS+Reality or XHTTP) to this VPS; avoid raw WireGuard/QUIC on this hop.")
	} else if hasUDP && udpRes.Status == probe.StatusOK && hasPMTU && wgMTU > 0 {
		addRec(fmt.Sprintf("UDP path supports WireGuard/AmneziaWG/Hysteria2; configure WireGuard MTU=%d and TCP MSS=%d.", wgMTU, tcpMSS))
	}

	headline := selectCheckHeadline(results, byName, udpDelayed, tcpCutoff16K, tcpCutoff64K, pathMTU)
	return Verdict{
		Headline:        headline,
		Findings:        findings,
		Recommendations: recs,
	}
}

func selectCheckHeadline(results []probe.Result, byName map[string]probe.Result, udpDelayed, tcpCutoff16K, tcpCutoff64K bool, pathMTU int) string {
	overall := probe.WorstStatus(results)
	if overall == probe.StatusOK {
		return "End-to-end path to VPS looks clean across all executed checks."
	}
	if overall == probe.StatusSkip {
		return "No paired checks were executed."
	}

	pmtuRes, hasPMTU := byName["pmtu"]
	udpRes, hasUDP := byName["udp"]
	tcpRes, hasTCP := byName["tcppayload"]

	if hasTCP && (tcpCutoff16K || tcpCutoff64K) {
		return "Stateful TCP/TLS payload cutoff detected on the path to VPS."
	}
	if hasUDP && udpDelayed && hasTCP && tcpRes.Status == probe.StatusOK {
		return "TCP path is clean, but UDP suffers delayed cutoff (stateful UDP DPI)."
	}
	if hasUDP && udpDelayed {
		return "Delayed UDP cutoff detected on the path to VPS."
	}
	if hasUDP && udpRes.Status == probe.StatusFail && hasTCP && tcpRes.Status == probe.StatusOK {
		return "TCP/TLS path to VPS is clean, but UDP is blocked or unusable."
	}
	if overall == probe.StatusWarn && hasPMTU && pmtuRes.Status == probe.StatusWarn && pathMTU > 0 && (!hasUDP || udpRes.Status == probe.StatusOK) && (!hasTCP || tcpRes.Status == probe.StatusOK) {
		return fmt.Sprintf("Path to VPS works cleanly, but requires reduced MTU (%d bytes).", pathMTU)
	}
	if overall == probe.StatusFail {
		return "Significant transport restrictions or failures detected on the path to VPS."
	}
	return "Partial degradation on the path to VPS; review details and recommendations."
}

func metricInt(m map[string]any, key string) (int, bool) {
	if m == nil {
		return 0, false
	}
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	default:
		return 0, false
	}
}

func metricBool(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	v, ok := m[key].(bool)
	return v, ok
}

func metricString(m map[string]any, key string) (string, bool) {
	if m == nil {
		return "", false
	}
	v, ok := m[key].(string)
	return v, ok
}
