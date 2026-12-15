package agent

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

// DNSCheckEvery is how often the server's resolver is checked again.
const DNSCheckEvery = 10 * time.Minute

// DNSDetectTimeout is the default per-probe timeout for DetectDNS.
const DNSDetectTimeout = 5 * time.Second

// dnsProbeDomains are resolved with the system resolver to tell a working
// resolver from a Fake-IP one (a transparent proxy such as Clash / mihomo
// TUN on the host answers 198.18.0.0/15) or a dead one.
var dnsProbeDomains = []string{"www.apple.com", "www.cloudflare.com", "dns.google"}

// lookupIP is the system resolver (replaced in tests).
var lookupIP = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// DetectDNS checks the system resolver. It only reads.
func DetectDNS(timeout time.Duration) agentproto.DNSEnv {
	if timeout <= 0 {
		timeout = DNSDetectTimeout
	}
	env := agentproto.DNSEnv{Status: agentproto.DNSUnreachable, CheckedAt: time.Now()}
	type res struct {
		ips []net.IPAddr
		err error
	}
	out := make([]res, len(dnsProbeDomains))
	var wg sync.WaitGroup
	for i, d := range dnsProbeDomains {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			out[i].ips, out[i].err = lookupIP(ctx, d)
		}()
	}
	wg.Wait()
	fake, seen := false, map[string]bool{}
	for _, r := range out {
		if r.err != nil || len(r.ips) == 0 {
			continue
		}
		env.Status = agentproto.DNSNormal
		for _, ip := range r.ips {
			v4 := ip.IP.To4()
			if v4 == nil {
				continue
			}
			if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
				fake = true
			}
			if s := v4.String(); !seen[s] && len(env.SampleIPs) < 6 {
				seen[s] = true
				env.SampleIPs = append(env.SampleIPs, s)
			}
		}
	}
	if fake {
		env.Status = agentproto.DNSFakeIP
	}
	if env.Status != agentproto.DNSNormal {
		updateDirectDoH(min(timeout, 3*time.Second))
	}
	return env
}

type dohCandidate struct {
	addr string
	url  string
}

var defaultDoHCandidates = []dohCandidate{
	{addr: "1.1.1.1:443", url: "https+local://1.1.1.1/dns-query"},
	{addr: "8.8.8.8:443", url: "https+local://8.8.8.8/dns-query"},
	{addr: "223.5.5.5:443", url: "https+local://223.5.5.5/dns-query"},
}

// probeDoH tests whether a DoH server is reachable over TLS (replaced in tests).
var probeDoH = func(ctx context.Context, addr string) error {
	d := &tls.Dialer{
		NetDialer: &net.Dialer{},
		Config:    &tls.Config{MinVersion: tls.VersionTLS12},
	}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	_ = c.Close()
	return nil
}

// directDoH answer for Xray when the system resolver cannot be used:
// DNS over HTTPS to IP addresses, sent directly (https+local bypasses the
// routing rules), so it neither depends on the system resolver nor gets
// caught by a transparent proxy's DNS hijack.
var (
	dohMu     sync.RWMutex
	directDoH = []any{"https+local://1.1.1.1/dns-query", "https+local://8.8.8.8/dns-query", "https+local://223.5.5.5/dns-query"}
)

func orderedDirectDoH() []any {
	dohMu.RLock()
	defer dohMu.RUnlock()
	out := make([]any, len(directDoH))
	copy(out, directDoH)
	return out
}

// updateDirectDoH probes the candidate DoH endpoints in parallel and places
// fast reachable servers first (then slow reachable, then unreachable), so
// Mainland China servers reach 223.5.5.5 immediately without timing out
// serially on 1.1.1.1 / 8.8.8.8 first.
func updateDirectDoH(timeout time.Duration) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	type probeRes struct {
		ok  bool
		rtt time.Duration
	}
	results := make([]probeRes, len(defaultDoHCandidates))
	var wg sync.WaitGroup
	for i, c := range defaultDoHCandidates {
		wg.Add(1)
		go func(i int, addr string) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			start := time.Now()
			if err := probeDoH(ctx, addr); err == nil {
				results[i] = probeRes{ok: true, rtt: time.Since(start)}
			}
		}(i, c.addr)
	}
	wg.Wait()

	var fast, slow, unreach []any
	for i, c := range defaultDoHCandidates {
		switch {
		case results[i].ok && results[i].rtt < 500*time.Millisecond:
			fast = append(fast, c.url)
		case results[i].ok:
			slow = append(slow, c.url)
		default:
			unreach = append(unreach, c.url)
		}
	}
	if len(fast)+len(slow) == 0 {
		return
	}
	ordered := make([]any, 0, len(defaultDoHCandidates))
	ordered = append(ordered, fast...)
	ordered = append(ordered, slow...)
	ordered = append(ordered, unreach...)
	dohMu.Lock()
	directDoH = ordered
	dohMu.Unlock()
}

// applyDNSAuto fills in a dns section for a configuration in DNS auto mode
// when the resolver is unusable, and makes freedom outbounds that resolve
// with the system (AsIs) use Xray's DNS instead. A normal resolver, or a
// configuration that has its own dns section, is left as it is.
func applyDNSAuto(cfg map[string]any, status string) {
	if _, has := cfg["dns"]; has {
		return
	}
	var strategy string
	switch status {
	case agentproto.DNSFakeIP:
		strategy = "UseIPv4" // the Fake-IP range is IPv4; real AAAA answers may not be routable either
	case agentproto.DNSUnreachable:
		strategy = "UseIP"
	default:
		return
	}
	cfg["dns"] = map[string]any{"servers": orderedDirectDoH(), "queryStrategy": strategy}
	outs, _ := cfg["outbounds"].([]any)
	for _, o := range outs {
		ob, _ := o.(map[string]any)
		if ob == nil || ob["protocol"] != "freedom" {
			continue
		}
		// the strategy lives in sockopt now (freedom.settings.domainStrategy
		// is the deprecated spelling): either one set to something other
		// than AsIs is the outbound's own choice
		st, _ := ob["settings"].(map[string]any)
		if ds, _ := st["domainStrategy"].(string); ds != "" && ds != "AsIs" {
			continue
		}
		ss, _ := ob["streamSettings"].(map[string]any)
		if ss == nil {
			ss = map[string]any{}
			ob["streamSettings"] = ss
		}
		so, _ := ss["sockopt"].(map[string]any)
		if so == nil {
			so = map[string]any{}
			ss["sockopt"] = so
		}
		if ds, _ := so["domainStrategy"].(string); ds == "" || ds == "AsIs" {
			so["domainStrategy"] = strategy
			if st != nil {
				delete(st, "domainStrategy")
			}
		}
	}
}
