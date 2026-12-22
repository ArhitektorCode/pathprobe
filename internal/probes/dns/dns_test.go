package dns

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ArhitektorCode/pathprobe/internal/probe"
)

type mockSystemResolver struct {
	records map[string][]netip.Addr
	errs    map[string]error
}

func (m mockSystemResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if err, ok := m.errs[host]; ok {
		return nil, err
	}
	return m.records[host], nil
}

type mockDoHRecord struct {
	ips   [][4]byte
	rcode dnsmessage.RCode
}

func newMockDoHServer(t *testing.T, answers map[string]mockDoHRecord) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("DoH method = %q, want POST", r.Method)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/dns-message" {
			t.Errorf("DoH Content-Type = %q, want application/dns-message", ct)
			http.Error(w, "bad content-type", http.StatusUnsupportedMediaType)
			return
		}
		if ac := r.Header.Get("Accept"); ac != "application/dns-message" {
			t.Errorf("DoH Accept = %q, want application/dns-message", ac)
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusBadRequest)
			return
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(body)
		if err != nil {
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		q, err := p.Question()
		if err != nil {
			http.Error(w, "no question", http.StatusBadRequest)
			return
		}
		domain := strings.TrimSuffix(q.Name.String(), ".")
		rec := answers[domain]

		respBuf := make([]byte, 0, 256)
		b := dnsmessage.NewBuilder(respBuf, dnsmessage.Header{
			ID:       hdr.ID,
			Response: true,
			RCode:    rec.rcode,
		})
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		for _, ip := range rec.ips {
			_ = b.AResource(
				dnsmessage.ResourceHeader{
					Name:  q.Name,
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				dnsmessage.AResource{A: ip},
			)
		}
		wire, err := b.Finish()
		if err != nil {
			http.Error(w, "encode failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
}

func TestDNSExactAndPrefixMatchPass(t *testing.T) {
	dohSrv := newMockDoHServer(t, map[string]mockDoHRecord{
		"example.com": {ips: [][4]byte{{93, 184, 216, 34}}},
		"cdn.example": {ips: [][4]byte{{104, 16, 132, 229}}},
	})
	defer dohSrv.Close()

	sys := mockSystemResolver{
		records: map[string][]netip.Addr{
			"example.com": {netip.MustParseAddr("93.184.216.34")},
			"cdn.example": {netip.MustParseAddr("104.16.10.5")},
		},
	}

	p := New(Config{
		Domains:        []string{"example.com. ", "cdn.example"},
		DoHEndpoints:   []string{dohSrv.URL},
		SystemResolver: sys,
		HTTPClient:     dohSrv.Client(),
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusOK {
		t.Fatalf("Status = %q, want %q (summary=%s)", res.Status, probe.StatusOK, res.Summary)
	}
	details := res.Details.(Details)
	if details.Domains[0].Verdict != VerdictExactMatch {
		t.Fatalf("domain 0 verdict = %q, want %q", details.Domains[0].Verdict, VerdictExactMatch)
	}
	if details.Domains[1].Verdict != VerdictPrefixMatch {
		t.Fatalf("domain 1 verdict = %q, want %q", details.Domains[1].Verdict, VerdictPrefixMatch)
	}
}

func TestDNSDetectsBogonSpoofingIncludingExtendedBogons(t *testing.T) {
	dohSrv := newMockDoHServer(t, map[string]mockDoHRecord{
		"blocked.example":  {ips: [][4]byte{{198, 51, 100, 10}}},
		"reserved.example": {ips: [][4]byte{{198, 51, 100, 11}}},
	})
	defer dohSrv.Close()

	sys := mockSystemResolver{
		records: map[string][]netip.Addr{
			"blocked.example":  {netip.MustParseAddr("127.0.0.1")},
			"reserved.example": {netip.MustParseAddr("240.0.0.1")},
		},
	}

	p := New(Config{
		Domains:        []string{"blocked.example", "reserved.example"},
		DoHEndpoints:   []string{dohSrv.URL},
		SystemResolver: sys,
		HTTPClient:     dohSrv.Client(),
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want %q", res.Status, probe.StatusFail)
	}
	for _, d := range res.Details.(Details).Domains {
		if d.Verdict != VerdictBogonSpoof {
			t.Fatalf("domain %s verdict = %q, want %q", d.Domain, d.Verdict, VerdictBogonSpoof)
		}
	}
}

func TestDNSDetectsSinkholeWithEmptyDomainEntriesInInput(t *testing.T) {
	dohSrv := newMockDoHServer(t, map[string]mockDoHRecord{
		"site-a.example": {ips: [][4]byte{{198, 51, 100, 1}}},
		"site-b.example": {ips: [][4]byte{{203, 0, 113, 2}}},
	})
	defer dohSrv.Close()

	sinkhole := netip.MustParseAddr("45.10.20.30")
	sys := mockSystemResolver{
		records: map[string][]netip.Addr{
			"site-a.example": {sinkhole},
			"site-b.example": {sinkhole},
		},
	}

	// Leading empty entries must not desynchronize detectSinkholes slice indexing.
	p := New(Config{
		Domains:        []string{"", " . ", "site-a.example", "", "site-b.example"},
		DoHEndpoints:   []string{dohSrv.URL},
		SystemResolver: sys,
		HTTPClient:     dohSrv.Client(),
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want %q", res.Status, probe.StatusFail)
	}
	details := res.Details.(Details)
	if len(details.SinkholeIPs) != 1 || details.SinkholeIPs[0] != "45.10.20.30" {
		t.Fatalf("SinkholeIPs = %v, want [45.10.20.30]", details.SinkholeIPs)
	}
	for _, d := range details.Domains {
		if d.Verdict != VerdictSinkholeDetected {
			t.Fatalf("domain %s verdict = %q, want %q", d.Domain, d.Verdict, VerdictSinkholeDetected)
		}
	}
}

func TestDNSBothFailedDoesNotClaimDoHSucceeded(t *testing.T) {
	badDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer badDoH.Close()

	sys := mockSystemResolver{
		errs: map[string]error{"offline.example": errors.New("network unreachable")},
	}

	p := New(Config{
		Domains:        []string{"offline.example"},
		DoHEndpoints:   []string{badDoH.URL},
		SystemResolver: sys,
		HTTPClient:     badDoH.Client(),
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want %q", res.Status, probe.StatusFail)
	}
	if strings.Contains(res.Summary, "DoH succeeded") {
		t.Fatalf("misleading summary for BothFailed: %q", res.Summary)
	}
	if got := res.Details.(Details).Domains[0].Verdict; got != VerdictBothFailed {
		t.Fatalf("verdict = %q, want %q", got, VerdictBothFailed)
	}
}

func TestDNSDoHFallbackNXDomainAndEmptyARecords(t *testing.T) {
	brokenDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "blocked", http.StatusForbidden)
	}))
	defer brokenDoH.Close()

	goodDoH := newMockDoHServer(t, map[string]mockDoHRecord{
		"nx.example":       {rcode: dnsmessage.RCodeNameError},
		"hijack.example":   {rcode: dnsmessage.RCodeNameError},
		"ipv6only.example": {ips: nil, rcode: dnsmessage.RCodeSuccess},
	})
	defer goodDoH.Close()

	sys := mockSystemResolver{
		records: map[string][]netip.Addr{
			"hijack.example":   {netip.MustParseAddr("198.51.100.99")},
			"ipv6only.example": nil,
		},
		errs: map[string]error{
			"nx.example": errors.New("no such host"),
		},
	}

	p := New(Config{
		Domains:        []string{"nx.example", "hijack.example", "ipv6only.example"},
		DoHEndpoints:   []string{brokenDoH.URL, goodDoH.URL},
		SystemResolver: sys,
		HTTPClient:     goodDoH.Client(),
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	details := res.Details.(Details)
	if details.ActiveDoHUsed != goodDoH.URL {
		t.Fatalf("ActiveDoHUsed = %q, want fallback %q", details.ActiveDoHUsed, goodDoH.URL)
	}
	if details.Domains[0].Verdict != VerdictBothNXDomain {
		t.Fatalf("nx.example verdict = %q, want %q", details.Domains[0].Verdict, VerdictBothNXDomain)
	}
	if details.Domains[1].Verdict != VerdictSpoofedNXDomain {
		t.Fatalf("hijack.example verdict = %q, want %q", details.Domains[1].Verdict, VerdictSpoofedNXDomain)
	}
	if details.Domains[2].Verdict != VerdictNoARecords {
		t.Fatalf("ipv6only.example verdict = %q, want %q", details.Domains[2].Verdict, VerdictNoARecords)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want fail due to spoofed NXDOMAIN", res.Status)
	}
}

func TestDNSAllEmptyDomainsReturnsError(t *testing.T) {
	p := New(Config{Domains: []string{"", "  ", "."}})
	if _, err := p.Run(context.Background()); err == nil {
		t.Fatal("expected error for empty normalized domain list")
	}
}

func TestDNSDetectsNXDomainMismatch(t *testing.T) {
	dohSrv := newMockDoHServer(t, map[string]mockDoHRecord{
		"filtered.example": {ips: [][4]byte{{198, 51, 100, 42}}},
	})
	defer dohSrv.Close()

	sys := mockSystemResolver{
		errs: map[string]error{
			"filtered.example": errors.New("no such host"),
		},
	}

	p := New(Config{
		Domains:        []string{"filtered.example"},
		DoHEndpoints:   []string{dohSrv.URL},
		SystemResolver: sys,
		HTTPClient:     dohSrv.Client(),
	})

	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if res.Status != probe.StatusFail {
		t.Fatalf("Status = %q, want %q", res.Status, probe.StatusFail)
	}
	if got := res.Details.(Details).Domains[0].Verdict; got != VerdictNXDomainMismatch {
		t.Fatalf("verdict = %q, want %q", got, VerdictNXDomainMismatch)
	}
}
