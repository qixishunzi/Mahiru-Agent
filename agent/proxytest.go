package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agent/xrayrt"
	"github.com/qixishunzi/Mahiru-Agent/internal/redact"
)

// Defaults of the proxy test (节点测速).
const (
	// LatencyURL is answered at Cloudflare's nearest edge, so the time is the
	// proxy path and not the distance to one far-away server.
	LatencyURL = "http://cp.cloudflare.com/generate_204"
	// SpeedtestServers lists the Speedtest (Ookla) servers nearest to the
	// asking address: asked through the node, nearest to the node's exit.
	// The speed test downloads from the first one (/download?size=…).
	SpeedtestServers = "https://www.speedtest.net/api/js/servers?engine=js&https_functional=true&limit=5"
	// DownloadURL serves as many bytes as asked for, from Cloudflare's edge
	// (at most 50 MB per request is accepted; a connection asks again); used
	// when Speedtest cannot be reached.
	DownloadURL = "https://speed.cloudflare.com/__down?bytes=50000000"
	// Cloudflare answers addresses it distrusts with a challenge page (HTTP
	// 403): the path through the node works, the test site refused. These
	// are tried next.
	FallbackLatencyURL  = "http://www.gstatic.com/generate_204"
	FallbackDownloadURL = "https://proof.ovh.net/files/100Mb.dat"
)

// speedTests run one at a time: two downloads at once share the line and
// both come out wrong.
var speedTests sync.Mutex

// ProxyTest measures a node through a temporary embedded Xray: p["config"] is
// a core config whose inbound is a loopback SOCKS port (p["socks_port"]) and
// whose only route is the node. p["mode"]:
//
//   - "latency" (default): three requests to LatencyURL, each on a new
//     connection through the node; the mean of the fastest two (the slowest
//     one carries the core's cold start).
//   - "speed": the latency, then downloads for p["seconds"] (default 8, at
//     most 15) on p["threads"] connections (1 or up to 8); the result is the
//     bytes that actually arrived over the time it took.
//
// The node's exit IP is reported in both modes. p["probe_url"] replaces the
// latency URL (the outbound test button sends its own).
func ProxyTest(ctx context.Context, p map[string]any, progress func(int, string)) (map[string]any, error) {
	cfgRaw, ok := p["config"]
	if !ok {
		return nil, errors.New("config missing")
	}
	port := pint(p, "socks_port", 0)
	if port < 1024 || port > 65535 {
		return nil, errors.New("invalid test port")
	}
	mode := pstr(p, "mode")
	if mode == "speed" {
		speedTests.Lock()
		defer speedTests.Unlock()
	}
	raw, _ := json.Marshal(cfgRaw)
	if err := xrayrt.Validate(raw); err != nil {
		return nil, err
	}
	rt := xrayrt.New()
	if _, err := rt.Apply(raw, true); err != nil {
		return nil, err
	}
	defer rt.Stop()
	progress(20, "test core started")
	dial := socks5Dialer("127.0.0.1:" + strconv.Itoa(port))

	// latency: a new connection per sample (no keep-alive)
	lc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true}}
	probes := []string{LatencyURL, FallbackLatencyURL}
	if u := pstr(p, "probe_url"); u != "" {
		probes = []string{u}
	}
	var samples []int64
	var lastErr error
	status := 0
	for _, probe := range probes {
		refused := false
		for range 3 {
			ms, code, err := timedGet(ctx, lc, probe)
			if err != nil {
				lastErr = err
				continue
			}
			status = code
			if code >= 400 {
				lastErr = errors.New("HTTP " + strconv.Itoa(code))
				refused = true
				continue
			}
			samples = append(samples, ms)
		}
		// only a refusing test site moves on to the next one; no answer
		// at all is the node's
		if len(samples) > 0 || !refused {
			break
		}
	}
	if len(samples) == 0 {
		msg := "no answer through the node"
		if lastErr != nil {
			msg = redact.String(lastErr.Error())
		}
		return map[string]any{"ok": false, "error": msg, "status": status}, nil
	}
	slices.Sort(samples)
	best := samples[:min(2, len(samples))]
	var sum int64
	for _, v := range best {
		sum += v
	}
	res := map[string]any{"ok": true, "latency_ms": sum / int64(len(best)), "samples": samples, "status": status}
	progress(40, "latency measured")

	hc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DialContext: dial}}
	if mode == "speed" {
		threads := min(max(pint(p, "threads", 1), 1), 8)
		secs := min(max(pint(p, "seconds", 8), 3), 15)
		url := pstr(p, "download_url")
		custom := strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://")
		var (
			n    int64
			took time.Duration
			err  error
		)
		if custom {
			n, took, err = download(ctx, dial, url, threads, time.Duration(secs)*time.Second)
		} else {
			// Speedtest first (the Ookla server nearest the node's exit),
			// then Cloudflare, then OVH
			if su, name, serr := speedtestServer(ctx, hc); serr == nil {
				n, took, err = download(ctx, dial, su, threads, time.Duration(secs)*time.Second)
				if n > 0 {
					res["speedtest_server"] = name
				}
			}
			for _, u := range []string{DownloadURL, FallbackDownloadURL} {
				if n > 0 {
					break
				}
				n, took, err = download(ctx, dial, u, threads, time.Duration(secs)*time.Second)
			}
		}
		res["threads"], res["bytes"], res["seconds"] = threads, n, took.Seconds()
		if took > 0 {
			res["down_bps"] = int64(float64(n*8) / took.Seconds())
		}
		if n == 0 {
			res["ok"] = false
			res["error"] = "the download did not start"
			if err != nil {
				res["error"] = "download: " + redact.String(err.Error())
			}
		}
		progress(85, "download measured")
	}
	if eg, err := probeEgress(ctx, hc); err == nil {
		res["egress_ip"] = eg["egress_ip"]
	}
	return res, nil
}

// speedtestServer asks Speedtest for its nearest server (through the node)
// and returns a download URL of it and its name.
func speedtestServer(ctx context.Context, hc *http.Client) (string, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, SpeedtestServers, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", errors.New("speedtest servers: HTTP " + strconv.Itoa(resp.StatusCode))
	}
	var list []struct {
		Host    string `json:"host"`
		Name    string `json:"name"`
		Sponsor string `json:"sponsor"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&list); err != nil {
		return "", "", err
	}
	// servers under Ookla's own host names carry valid certificates; others
	// may not answer HTTPS: those go last, and each is tried with a tiny
	// download before it is used
	sort.SliceStable(list, func(i, j int) bool {
		return strings.Contains(list[i].Host, ".prod.hosts.ooklaserver.net") && !strings.Contains(list[j].Host, ".prod.hosts.ooklaserver.net")
	})
	for _, s := range list {
		if s.Host == "" || strings.ContainsAny(s.Host, "/?#@ ") {
			continue
		}
		base := "https://" + s.Host + "/download?size="
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, base+"1000", nil)
		if err == nil {
			if r, err := hc.Do(req); err == nil {
				io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
				r.Body.Close()
				if r.StatusCode == http.StatusOK {
					cancel()
					return base + "25000000", strings.TrimSpace(s.Sponsor + " · " + s.Name), nil
				}
			}
		}
		cancel()
	}
	return "", "", errors.New("speedtest: no server answered")
}

func timedGet(ctx context.Context, hc *http.Client, url string) (int64, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, err
	}
	start := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return 0, 0, err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	return time.Since(start).Milliseconds(), resp.StatusCode, nil
}

// download reads from url on `threads` connections until the time is up and
// returns the bytes received and the time from the start.
func download(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), url string, threads int, d time.Duration) (int64, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	hc := &http.Client{Transport: &http.Transport{DialContext: dial, MaxIdleConnsPerHost: threads}}
	var (
		mu       sync.Mutex
		total    int64
		firstErr error
	)
	add := func(n int, err error) {
		mu.Lock()
		defer mu.Unlock()
		total += int64(n)
		if firstErr == nil && err != nil {
			firstErr = err
		}
	}
	start := time.Now()
	var wg sync.WaitGroup
	for range threads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 64<<10)
			for ctx.Err() == nil {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
				if err != nil {
					add(0, err)
					return
				}
				resp, err := hc.Do(req)
				if err == nil && resp.StatusCode/100 != 2 {
					resp.Body.Close()
					err = errors.New("HTTP " + resp.Status)
				}
				if err != nil {
					if ctx.Err() == nil {
						add(0, err)
						time.Sleep(200 * time.Millisecond) // a refused request is not retried in a tight loop
					}
					continue
				}
				for {
					n, err := resp.Body.Read(buf)
					add(n, nil)
					if err != nil {
						break
					}
				}
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	took := time.Since(start)
	mu.Lock()
	defer mu.Unlock()
	return total, took, firstErr
}
