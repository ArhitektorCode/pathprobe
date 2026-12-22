package dns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ArhitektorCode/pathprobe/internal/probe"
)

const DefaultTimeout = 5 * time.Second

var extraBogonPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// Verdict classifies the comparison between system DNS and DoH for one domain.
type Verdict string

const (
	VerdictExactMatch       Verdict = "exact_match"
	VerdictPrefixMatch      Verdict = "prefix_match"
	VerdictNoARecords       Verdict = "no_a_records"
	VerdictBothNXDomain     Verdict = "both_nxdomain"
	VerdictDivergentIPs     Verdict = "divergent_ips"
	VerdictBogonSpoof       Verdict = "bogon_spoof"
	VerdictSpoofedNXDomain  Verdict = "spoofed_nxdomain"
	VerdictNXDomainMismatch Verdict = "nxdomain_mismatch"
	VerdictSinkholeDetected Verdict = "sinkhole_detected"
	VerdictDoHUnavailable   Verdict = "doh_unavailable"
	VerdictBothFailed       Verdict = "both_failed"
)

// SystemResolver resolves IPv4 addresses via the local OS resolver.
type SystemResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Config configures the DNS integrity probe.
type Config struct {
	Domains        []string
	DoHEndpoints   []string
	Timeout        time.Duration
	SystemResolver SystemResolver
	HTTPClient     *http.Client
}

// DomainReport holds resolution comparison data for a single domain.
type DomainReport struct {
	Domain          string   `json:"domain"`
	Verdict         Verdict  `json:"verdict"`
	SystemIPs       []string `json:"system_ips,omitempty"`
	DoHIPs          []string `json:"doh_ips,omitempty"`
	DoHEndpoint     string   `json:"doh_endpoint,omitempty"`
	SystemLatencyMs int64    `json:"system_latency_ms"`
	DoHLatencyMs    int64    `json:"doh_latency_ms"`
	SystemError     string   `json:"system_error,omitempty"`
	DoHError        string   `json:"doh_error,omitempty"`
}

// Details is attached to probe.Result.Details.
type Details struct {
	Domains       []DomainReport `json:"domains"`
	SinkholeIPs   []string       `json:"sinkhole_ips,omitempty"`
	ActiveDoHUsed string         `json:"active_doh_used,omitempty"`
}

// Probe compares system DNS responses against RFC 8484 DNS-over-HTTPS.
type Probe struct {
	cfg Config
}

// DefaultDomains returns neutral domains with stable IP pools for DNS comparison.
func DefaultDomains() []string {
	return []string{
		"example.com",
		"cloudflare.com",
		"wikipedia.org",
		"iana.org",
		"quad9.net",
	}
}

// DefaultDoHEndpoints returns IP-based RFC 8484 endpoints with valid IP SAN certificates
// so DoH verification does not bootstrap through a potentially poisoned system DNS resolver.
func DefaultDoHEndpoints() []string {
	return []string{
		"https://1.1.1.1/dns-query",
		"https://8.8.8.8/dns-query",
		"https://9.9.9.9/dns-query",
	}
}

// New creates a configured DNS integrity probe.
func New(cfg Config) *Probe {
	if len(cfg.Domains) == 0 {
		cfg.Domains = DefaultDomains()
	}
	if len(cfg.DoHEndpoints) == 0 {
		cfg.DoHEndpoints = DefaultDoHEndpoints()
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.SystemResolver == nil {
		cfg.SystemResolver = net.DefaultResolver
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: cfg.Timeout}
	}
	return &Probe{cfg: cfg}
}

// Name returns the probe identifier.
func (p *Probe) Name() string {
	return "dns"
}

type dohAnswer struct {
	ips      []netip.Addr
	rcode    dnsmessage.RCode
	endpoint string
}

// Run executes the DNS comparison across all configured domains.
func (p *Probe) Run(ctx context.Context) (probe.Result, error) {
	if err := ctx.Err(); err != nil {
		return probe.Result{}, err
	}

	domains := normalizeDomains(p.cfg.Domains)
	if len(domains) == 0 {
		return probe.Result{}, fmt.Errorf("no valid domains provided for DNS probe")
	}

	start := time.Now()
	reports := make([]DomainReport, len(domains))
	sysAddrsByIdx := make([][]netip.Addr, len(domains))
	dohAddrsByIdx := make([][]netip.Addr, len(domains))

	activeDoH := ""
	for i, domain := range domains {
		if err := ctx.Err(); err != nil {
			return probe.Result{}, err
		}

		sysStart := time.Now()
		sysCtx, cancelSys := context.WithTimeout(ctx, p.cfg.Timeout)
		sysIPs, sysErr := p.cfg.SystemResolver.LookupNetIP(sysCtx, "ip4", domain)
		cancelSys()
		sysMs := time.Since(sysStart).Milliseconds()
		if ctx.Err() != nil {
			return probe.Result{}, ctx.Err()
		}

		dohStart := time.Now()
		ans, dohErr := p.queryDoHWithFallback(ctx, domain)
		dohMs := time.Since(dohStart).Milliseconds()
		if ctx.Err() != nil {
			return probe.Result{}, ctx.Err()
		}
		if ans.endpoint != "" && activeDoH == "" {
			activeDoH = ans.endpoint
		}

		sysIPs = uniqueIPv4(sysIPs)
		dohIPs := uniqueIPv4(ans.ips)
		sysAddrsByIdx[i] = sysIPs
		dohAddrsByIdx[i] = dohIPs

		rep := DomainReport{
			Domain:          domain,
			Verdict:         classifyDomain(sysIPs, sysErr, dohIPs, ans.rcode, dohErr),
			SystemIPs:       addrsToStrings(sysIPs),
			DoHIPs:          addrsToStrings(dohIPs),
			DoHEndpoint:     ans.endpoint,
			SystemLatencyMs: sysMs,
			DoHLatencyMs:    dohMs,
		}
		if sysErr != nil {
			rep.SystemError = sysErr.Error()
		}
		if dohErr != nil {
			rep.DoHError = dohErr.Error()
		} else if ans.rcode != dnsmessage.RCodeSuccess {
			rep.DoHError = fmt.Sprintf("DNS %s", ans.rcode.String())
		}
		reports[i] = rep
	}

	// Detect ISP sinkhole pages where multiple unrelated domains resolve to the same spoofed IP.
	sinkholeIPs := detectSinkholes(reports, sysAddrsByIdx, dohAddrsByIdx)

	var (
		okCount         int
		divergentCount  int
		dohFailCount    int
		spoofCount      int
		nxMismatchCount int
		bothFailedCount int
	)
	for _, r := range reports {
		switch r.Verdict {
		case VerdictExactMatch, VerdictPrefixMatch, VerdictNoARecords, VerdictBothNXDomain:
			okCount++
		case VerdictDivergentIPs:
			divergentCount++
		case VerdictDoHUnavailable:
			dohFailCount++
		case VerdictBogonSpoof, VerdictSinkholeDetected, VerdictSpoofedNXDomain:
			spoofCount++
		case VerdictNXDomainMismatch:
			nxMismatchCount++
		case VerdictBothFailed:
			bothFailedCount++
		}
	}

	warnCount := divergentCount + dohFailCount
	failCount := spoofCount + nxMismatchCount + bothFailedCount

	status := probe.StatusOK
	summary := fmt.Sprintf("system DNS matches DoH on %d/%d domains", okCount, len(reports))
	var recs []string

	switch {
	case spoofCount > 0:
		status = probe.StatusFail
		summary = fmt.Sprintf("DNS spoofing/sinkhole detected on %d/%d domains", spoofCount, len(reports))
		recs = append(recs,
			"System DNS returns spoofed/bogon or shared sinkhole IPs; switch to encrypted DNS (DoH/DoT) or route DNS through your tunnel.",
		)
	case nxMismatchCount > 0:
		status = probe.StatusFail
		summary = fmt.Sprintf("system DNS failed where DoH succeeded on %d/%d domains", nxMismatchCount, len(reports))
		recs = append(recs, "System DNS is blocking or dropping queries that resolve cleanly over DoH; configure DoH/DoT.")
	case bothFailedCount > 0:
		status = probe.StatusFail
		summary = fmt.Sprintf("both system DNS and DoH failed on %d/%d domains", bothFailedCount, len(reports))
		recs = append(recs, "Check internet connectivity and verify target domain names.")
	case dohFailCount == len(reports):
		status = probe.StatusWarn
		summary = "all DoH reference endpoints were unreachable; could not verify system DNS integrity"
		recs = append(recs, "Public DoH resolvers appear unreachable on this network; test with a custom --doh-url.")
	case dohFailCount > 0 && divergentCount > 0:
		status = probe.StatusWarn
		summary = fmt.Sprintf("%d/%d matched, %d divergent IPs, %d DoH unavailable", okCount, len(reports), divergentCount, dohFailCount)
	case dohFailCount > 0:
		status = probe.StatusWarn
		summary = fmt.Sprintf("%d/%d matched; DoH was unreachable on %d domain(s)", okCount, len(reports), dohFailCount)
	case divergentCount > 0:
		status = probe.StatusWarn
		summary = fmt.Sprintf("%d/%d domains matched, %d showed divergent IPs (possible GeoDNS/CDN or transparent proxy)", okCount, len(reports), divergentCount)
	}

	dur := time.Since(start)
	return probe.Result{
		Name:       p.Name(),
		Status:     status,
		Summary:    summary,
		Duration:   dur,
		DurationMs: dur.Milliseconds(),
		Metrics: map[string]any{
			"domains_total": len(reports),
			"domains_ok":    okCount,
			"domains_warn":  warnCount,
			"domains_fail":  failCount,
			"sinkhole_ips":  len(sinkholeIPs),
		},
		Details: Details{
			Domains:       reports,
			SinkholeIPs:   sinkholeIPs,
			ActiveDoHUsed: activeDoH,
		},
		Recommendations: recs,
	}, nil
}

func normalizeDomains(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, d := range raw {
		clean := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(d), ".")))
		if clean == "" {
			continue
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

func (p *Probe) queryDoHWithFallback(ctx context.Context, domain string) (dohAnswer, error) {
	var lastErr error
	for _, rawEP := range p.cfg.DoHEndpoints {
		ep := strings.TrimSpace(rawEP)
		if ep == "" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return dohAnswer{}, err
		}
		qCtx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
		ips, rcode, err := p.queryDoH(qCtx, ep, domain)
		cancel()
		if err == nil {
			return dohAnswer{ips: ips, rcode: rcode, endpoint: ep}, nil
		}
		lastErr = fmt.Errorf("%s: %w", ep, err)
	}
	if lastErr == nil {
		lastErr = errors.New("no valid DoH endpoints configured")
	}
	return dohAnswer{}, lastErr
}

func (p *Probe) queryDoH(ctx context.Context, endpoint, domain string) ([]netip.Addr, dnsmessage.RCode, error) {
	wireQuery, err := buildDNSQueryA(domain)
	if err != nil {
		return nil, 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wireQuery))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, 0, err
	}
	return parseDNSResponseA(body)
}

func buildDNSQueryA(domain string) ([]byte, error) {
	fqdn := domain
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return nil, fmt.Errorf("invalid domain %q: %w", domain, err)
	}

	buf := make([]byte, 0, 128)
	b := dnsmessage.NewBuilder(buf, dnsmessage.Header{
		ID:               0,
		RecursionDesired: true,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{
		Name:  name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		return nil, err
	}
	return b.Finish()
}

func parseDNSResponseA(msg []byte) ([]netip.Addr, dnsmessage.RCode, error) {
	var parser dnsmessage.Parser
	hdr, err := parser.Start(msg)
	if err != nil {
		return nil, 0, fmt.Errorf("parse DNS header: %w", err)
	}
	if hdr.RCode == dnsmessage.RCodeNameError {
		return nil, hdr.RCode, nil
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		return nil, hdr.RCode, fmt.Errorf("DNS rcode %v", hdr.RCode)
	}
	if err := parser.SkipAllQuestions(); err != nil {
		return nil, hdr.RCode, fmt.Errorf("skip DNS questions: %w", err)
	}

	var addrs []netip.Addr
	for {
		ah, err := parser.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, hdr.RCode, fmt.Errorf("parse DNS answer header: %w", err)
		}
		if ah.Type == dnsmessage.TypeA {
			rec, err := parser.AResource()
			if err != nil {
				return nil, hdr.RCode, fmt.Errorf("parse A record: %w", err)
			}
			addrs = append(addrs, netip.AddrFrom4(rec.A))
		} else {
			if err := parser.SkipAnswer(); err != nil {
				return nil, hdr.RCode, fmt.Errorf("skip non-A answer: %w", err)
			}
		}
	}
	return uniqueIPv4(addrs), hdr.RCode, nil
}

func classifyDomain(sysIPs []netip.Addr, sysErr error, dohIPs []netip.Addr, dohRCode dnsmessage.RCode, dohErr error) Verdict {
	if dohErr != nil {
		if sysErr != nil || len(sysIPs) == 0 {
			return VerdictBothFailed
		}
		return VerdictDoHUnavailable
	}

	if dohRCode == dnsmessage.RCodeNameError {
		if sysErr != nil || len(sysIPs) == 0 {
			return VerdictBothNXDomain
		}
		return VerdictSpoofedNXDomain
	}

	if sysErr != nil || len(sysIPs) == 0 {
		if len(dohIPs) > 0 {
			return VerdictNXDomainMismatch
		}
		return VerdictNoARecords
	}

	// Flag private/bogon system answers whenever DoH returned either public IPs or no A records.
	dohHasBogon := false
	for _, ip := range dohIPs {
		if isBogonOrPrivate(ip) {
			dohHasBogon = true
			break
		}
	}
	if !dohHasBogon {
		for _, ip := range sysIPs {
			if isBogonOrPrivate(ip) {
				return VerdictBogonSpoof
			}
		}
	}

	if len(dohIPs) == 0 {
		return VerdictDivergentIPs
	}

	for _, s := range sysIPs {
		if slices.Contains(dohIPs, s) {
			return VerdictExactMatch
		}
	}

	// CDN / GeoDNS endpoints frequently return different edges within the same /16 block.
	for _, s := range sysIPs {
		sp, err := s.Prefix(16)
		if err != nil {
			continue
		}
		for _, d := range dohIPs {
			if sp.Contains(d) {
				return VerdictPrefixMatch
			}
		}
	}

	return VerdictDivergentIPs
}

func detectSinkholes(reports []DomainReport, sysAddrs, dohAddrs [][]netip.Addr) []string {
	ipToDomainIdx := make(map[netip.Addr][]int)
	for i, rep := range reports {
		if rep.Verdict != VerdictDivergentIPs || len(dohAddrs[i]) == 0 {
			continue
		}
		for _, ip := range sysAddrs[i] {
			if !slices.Contains(dohAddrs[i], ip) {
				ipToDomainIdx[ip] = append(ipToDomainIdx[ip], i)
			}
		}
	}

	var sinkholes []string
	for ip, indices := range ipToDomainIdx {
		if len(indices) < 2 {
			continue
		}
		// Only flag as a sinkhole if DoH returned non-empty disjoint IP sets for those domains.
		if hasDistinctDoH(indices, dohAddrs) {
			sinkholes = append(sinkholes, ip.String())
			for _, idx := range indices {
				reports[idx].Verdict = VerdictSinkholeDetected
			}
		}
	}
	slices.Sort(sinkholes)
	return sinkholes
}

func hasDistinctDoH(indices []int, dohAddrs [][]netip.Addr) bool {
	if len(indices) < 2 {
		return false
	}
	first := dohAddrs[indices[0]]
	if len(first) == 0 {
		return false
	}
	for _, idx := range indices[1:] {
		if len(dohAddrs[idx]) == 0 {
			continue
		}
		shared := false
		for _, ip := range dohAddrs[idx] {
			if slices.Contains(first, ip) {
				shared = true
				break
			}
		}
		if !shared {
			return true
		}
	}
	return false
}

func isBogonOrPrivate(addr netip.Addr) bool {
	if addr.IsLoopback() ||
		addr.IsUnspecified() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() {
		return true
	}
	for _, prefix := range extraBogonPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func uniqueIPv4(in []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(in))
	out := make([]netip.Addr, 0, len(in))
	for _, addr := range in {
		addr = addr.Unmap()
		if !addr.Is4() {
			continue
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int {
		return a.Compare(b)
	})
	return out
}

func addrsToStrings(in []netip.Addr) []string {
	out := make([]string, 0, len(in))
	for _, addr := range in {
		out = append(out, addr.String())
	}
	return out
}
