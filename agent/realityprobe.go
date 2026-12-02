package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A REALITY target must speak TLS 1.3 with X25519 (REALITY borrows that
// handshake) and should offer HTTP/2. realityProbe checks candidate sites
// from this server — the handshake a REALITY client triggers happens here —
// and measures how long it takes. Used by "steal yourself": pointing REALITY
// at a domain the administrator owns instead of a third-party site.

var reDomain = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)

// RealityProbeResult is one probed site.
type RealityProbeResult struct {
	Domain    string   `json:"domain"`
	Port      int      `json:"port"`
	OK        bool     `json:"ok"` // usable as a REALITY target: TLS 1.3 + X25519 + valid certificate
	TLS13     bool     `json:"tls13"`
	H2        bool     `json:"h2"`
	CertValid bool     `json:"cert_valid"`
	LatencyMS int64    `json:"latency_ms"` // TCP connect + TLS handshake
	IPs       []string `json:"ips"`        // what the domain resolves to here
	Error     string   `json:"error,omitempty"`
}

const maxRealityTargets = 20

func realityProbe(ctx context.Context, p map[string]any) (map[string]any, error) {
	raw, _ := p["targets"].([]any)
	if len(raw) == 0 {
		return nil, errors.New("no targets")
	}
	if len(raw) > maxRealityTargets {
		raw = raw[:maxRealityTargets]
	}
	type target struct {
		domain string
		port   int
	}
	var targets []target
	for _, r := range raw {
		s, _ := r.(string)
		host, port := s, 443
		if h, ps, err := net.SplitHostPort(s); err == nil {
			n, err := strconv.Atoi(ps)
			if err != nil || n < 1 || n > 65535 {
				return nil, errors.New("invalid target port")
			}
			host, port = h, n
		}
		host = strings.ToLower(strings.TrimSpace(host))
		// REALITY targets are named sites (SNI): no IP literals
		labels := strings.Split(host, ".")
		if !reDomain.MatchString(host) || net.ParseIP(host) != nil || strings.Trim(labels[len(labels)-1], "0123456789") == "" {
			return nil, errors.New("invalid target domain")
		}
		targets = append(targets, target{host, port})
	}
	results := make([]RealityProbeResult, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i, t := range targets {
		wg.Add(1)
		go func(i int, domain string, port int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = probeRealityTarget(ctx, domain, port)
		}(i, t.domain, t.port)
	}
	wg.Wait()
	out := make([]any, len(results))
	for i, r := range results {
		out[i] = r
	}
	return map[string]any{"results": out}, nil
}

func probeRealityTarget(ctx context.Context, domain string, port int) RealityProbeResult {
	r := RealityProbeResult{Domain: domain, Port: port}
	rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	addrs, err := net.DefaultResolver.LookupHost(rctx, domain)
	cancel()
	if err != nil || len(addrs) == 0 {
		r.Error = "DNS: " + errString(err, "no address")
		return r
	}
	r.IPs = addrs
	hctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	start := time.Now()
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{
		ServerName:       domain,
		NextProtos:       []string{"h2", "http/1.1"},
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}}
	conn, err := d.DialContext(hctx, "tcp", net.JoinHostPort(domain, strconv.Itoa(port)))
	if err != nil {
		// a failure only because of the certificate still tells us about TLS 1.3
		var cerr *tls.CertificateVerificationError
		if errors.As(err, &cerr) {
			r.Error = "certificate: " + cerr.Err.Error()
		} else {
			r.Error = err.Error()
		}
		return r
	}
	defer conn.Close()
	r.LatencyMS = time.Since(start).Milliseconds()
	st := conn.(*tls.Conn).ConnectionState()
	r.TLS13 = st.Version == tls.VersionTLS13
	r.H2 = st.NegotiatedProtocol == "h2"
	r.CertValid = true
	r.OK = r.TLS13
	if !r.TLS13 {
		r.Error = "the site does not offer TLS 1.3"
	}
	return r
}

func errString(err error, def string) string {
	if err != nil {
		return err.Error()
	}
	return def
}
