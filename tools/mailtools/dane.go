package mailtools

import (
	"context"
	"fmt"
	"time"

	"github.com/miekg/dns"
)

type TLSARecord struct {
	Usage        uint8  `json:"usage"`
	Selector     uint8  `json:"selector"`
	MatchingType uint8  `json:"matching_type"`
	Certificate  string `json:"certificate"`
}

type DANEAnalysis struct {
	Configured   bool         `json:"configured"`
	DNSSECValid  bool         `json:"dnssec_valid"`
	Records      []TLSARecord `json:"records,omitempty"`
	Status       string       `json:"status"` // pass, warn, info
	StatusMsg    string       `json:"status_msg"`
	RolloverSafe bool         `json:"rollover_safe"`
}

// CheckDANE queries TLSA records at _25._tcp.<mxHost> and checks DNSSEC Authenticated Data (AD).
func CheckDANE(ctx context.Context, mxHost string) *DANEAnalysis {
	res := &DANEAnalysis{Status: "info", StatusMsg: "No DANE TLSA records configured for MX"}
	m := new(dns.Msg).SetQuestion("_25._tcp."+mxHost+".", dns.TypeTLSA)
	m.SetEdns0(4096, true)
	m.AuthenticatedData = true
	in, _, err := (&dns.Client{Timeout: 3 * time.Second}).ExchangeContext(ctx, m, "1.1.1.1:53")
	if err != nil {
		return res
	}
	for _, ans := range in.Answer {
		if t, ok := ans.(*dns.TLSA); ok {
			res.Records = append(res.Records, TLSARecord{t.Usage, t.Selector, t.MatchingType, t.Certificate})
		}
	}
	if len(res.Records) == 0 {
		return res
	}
	res.Configured, res.DNSSECValid, res.RolloverSafe = true, in.AuthenticatedData, len(res.Records) >= 2
	switch {
	case !res.DNSSECValid:
		res.Status, res.StatusMsg = "warn", "TLSA records found, but DNSSEC validation (AD bit) is missing — untrusted by sending MTAs (RFC 7672)"
	case res.RolloverSafe:
		res.Status, res.StatusMsg = "pass", fmt.Sprintf("DANE TLSA validated with DNSSEC (%d records, rollover-ready)", len(res.Records))
	default:
		res.Status, res.StatusMsg = "pass", fmt.Sprintf("DANE TLSA validated with DNSSEC (%d record)", len(res.Records))
	}
	return res
}
