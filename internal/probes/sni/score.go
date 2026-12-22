package sni

import "slices"

// PayloadStatus classifies how payload download behaved after the TLS handshake.
type PayloadStatus string

const (
	PayloadOK      PayloadStatus = "ok"
	PayloadSmall   PayloadStatus = "small"
	PayloadStalled PayloadStatus = "stalled"
	PayloadReset   PayloadStatus = "reset"
	PayloadSkipped PayloadStatus = "skipped"
	PayloadError   PayloadStatus = "error"
)

// Candidate holds full diagnostic and Reality-suitability telemetry for one endpoint.
type Candidate struct {
	DialHost          string        `json:"dial_host"`
	Port              int           `json:"port"`
	SNI               string        `json:"sni"`
	DiscoveredFromIP  bool          `json:"discovered_from_ip,omitempty"`
	Suitable          bool          `json:"suitable"`
	Score             int           `json:"score"`
	TLSVersion        string        `json:"tls_version,omitempty"`
	ALPN              string        `json:"alpn,omitempty"`
	CertValid         bool          `json:"cert_valid"`
	CertDaysLeft      int           `json:"cert_days_left,omitempty"`
	CertIssuer        string        `json:"cert_issuer,omitempty"`
	CertSANs          []string      `json:"cert_sans,omitempty"`
	TCPMs             int64         `json:"tcp_ms,omitempty"`
	TLSMs             int64         `json:"tls_ms,omitempty"`
	TotalRTTMs        int64         `json:"total_rtt_ms,omitempty"`
	HTTPStatus        int           `json:"http_status,omitempty"`
	RedirectLocation  string        `json:"redirect_location,omitempty"`
	CrossHostRedirect bool          `json:"cross_host_redirect,omitempty"`
	PayloadBytes      int           `json:"payload_bytes"`
	PayloadStatus     PayloadStatus `json:"payload_status"`
	Cutoff16K         bool          `json:"cutoff_16k,omitempty"`
	Error             string        `json:"error,omitempty"`
}

// Evaluate computes Suitability and Score (0..100) for a completed Candidate.
func Evaluate(c *Candidate) {
	c.TotalRTTMs = c.TCPMs + c.TLSMs
	c.Suitable = false
	c.Score = 0

	if c.Error != "" {
		return
	}
	if c.TLSVersion != "TLS 1.3" {
		return
	}
	if !c.CertValid || c.CertDaysLeft <= 0 {
		return
	}
	if c.Cutoff16K || c.PayloadStatus == PayloadStalled || c.PayloadStatus == PayloadReset || c.PayloadStatus == PayloadError {
		return
	}
	if c.HTTPStatus == 0 || c.HTTPStatus >= 500 {
		return
	}

	c.Suitable = true
	score := 35 // TLS 1.3 + verified non-expired certificate

	if c.ALPN == "h2" {
		score += 20
	}

	switch c.PayloadStatus {
	case PayloadOK:
		score += 20
	case PayloadSmall:
		if c.PayloadBytes >= 16*1024 {
			score += 10
		} else {
			score += 5
		}
	}

	switch {
	case c.HTTPStatus >= 200 && c.HTTPStatus < 300:
		score += 10
	case c.HTTPStatus >= 300 && c.HTTPStatus < 400 && !c.CrossHostRedirect:
		score += 6
	case c.HTTPStatus == 404 || c.HTTPStatus == 405:
		score += 3
	}

	switch {
	case c.TotalRTTMs <= 50:
		score += 10
	case c.TotalRTTMs <= 100:
		score += 8
	case c.TotalRTTMs <= 200:
		score += 5
	case c.TotalRTTMs <= 350:
		score += 2
	}

	switch {
	case c.CertDaysLeft >= 30:
		score += 5
	case c.CertDaysLeft >= 7:
		score += 2
	}

	c.Score = score
}

// SortCandidates orders candidates deterministically: suitable first, higher score, lower RTT, then SNI.
func SortCandidates(candidates []Candidate) {
	slices.SortFunc(candidates, func(a, b Candidate) int {
		if a.Suitable != b.Suitable {
			if a.Suitable {
				return -1
			}
			return 1
		}
		if a.Score != b.Score {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		if a.TotalRTTMs != b.TotalRTTMs {
			if a.TotalRTTMs < b.TotalRTTMs {
				return -1
			}
			return 1
		}
		if a.SNI < b.SNI {
			return -1
		}
		if a.SNI > b.SNI {
			return 1
		}
		if a.DialHost < b.DialHost {
			return -1
		}
		if a.DialHost > b.DialHost {
			return 1
		}
		if a.Port < b.Port {
			return -1
		}
		if a.Port > b.Port {
			return 1
		}
		return 0
	})
}
