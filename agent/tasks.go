package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agent/xrayrt"
	"github.com/qixishunzi/Mahiru-Agent/agentproto"
	"github.com/qixishunzi/Mahiru-Agent/internal/redact"
)

// TaskRunner executes whitelisted structured tasks. There is no generic shell.
type TaskRunner struct {
	A        *Agent
	mu       sync.Mutex
	running  map[string]context.CancelFunc
	done     map[string]agentproto.TaskResult // idempotency cache
	order    []string
	sem      chan struct{}
	execHook func(ctx context.Context, task agentproto.Task, progress func(int, string)) (map[string]any, error)
}

func newTaskRunner(a *Agent) *TaskRunner {
	tr := &TaskRunner{A: a, running: map[string]context.CancelFunc{}, done: map[string]agentproto.TaskResult{}, sem: make(chan struct{}, 4)}
	tr.load()
	return tr
}

func (t *TaskRunner) cachePath() string { return filepath.Join(t.A.cfg.DataDir, "state", "tasks.json") }

func (t *TaskRunner) load() {
	raw, err := os.ReadFile(t.cachePath())
	if err != nil {
		return
	}
	var m struct {
		Order []string                         `json:"order"`
		Done  map[string]agentproto.TaskResult `json:"done"`
	}
	if json.Unmarshal(raw, &m) == nil && m.Done != nil {
		t.order, t.done = m.Order, m.Done
	}
}

func (t *TaskRunner) save() {
	raw, _ := json.Marshal(map[string]any{"order": t.order, "done": t.done})
	os.MkdirAll(filepath.Dir(t.cachePath()), 0o700)
	writeSync(t.cachePath(), raw)
}

// Run starts a task (idempotently).
func (t *TaskRunner) Run(task agentproto.Task) {
	key := task.IdempotencyKey
	if key == "" {
		key = task.TaskID
	}
	t.mu.Lock()
	if res, ok := t.done[key]; ok {
		t.mu.Unlock()
		res.TaskID = task.TaskID
		t.A.conn.Send(agentproto.TypeTaskResult, res)
		return
	}
	if _, ok := t.running[task.TaskID]; ok {
		t.mu.Unlock()
		return
	}
	timeout := time.Duration(task.TimeoutSec) * time.Second
	if timeout <= 0 || timeout > 2*time.Hour {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	t.running[task.TaskID] = cancel
	t.mu.Unlock()
	go func() {
		t.sem <- struct{}{}
		defer func() { <-t.sem }()
		defer cancel()
		rawProgress := func(p int, msg string) {
			t.A.conn.Send(agentproto.TypeTaskProg, agentproto.TaskProgress{TaskID: task.TaskID, Progress: p, Message: redact.String(msg)})
		}
		var progressed atomic.Bool
		progress := func(p int, msg string) {
			progressed.Store(true)
			rawProgress(p, msg)
		}
		rawProgress(1, "started")
		result, err := t.safeExec(ctx, task, progress)
		if err == nil && !progressed.Load() {
			rawProgress(100, "")
		}
		res := agentproto.TaskResult{TaskID: task.TaskID, Status: agentproto.TaskSucceeded, Result: result}
		if err != nil {
			res.Status = agentproto.TaskFailed
			if errors.Is(ctx.Err(), context.Canceled) {
				res.Status = agentproto.TaskCancelled
			}
			res.Error = redact.String(err.Error())
		}
		t.mu.Lock()
		delete(t.running, task.TaskID)
		t.done[key] = res
		t.order = append(t.order, key)
		for len(t.order) > 1000 {
			delete(t.done, t.order[0])
			t.order = t.order[1:]
		}
		t.save()
		t.mu.Unlock()
		t.A.conn.Send(agentproto.TypeTaskResult, res)
	}()
}

// Cancel cancels a running task.
func (t *TaskRunner) Cancel(id string) {
	t.mu.Lock()
	if c, ok := t.running[id]; ok {
		c()
	}
	t.mu.Unlock()
}

func pstr(p map[string]any, k string) string {
	if v, ok := p[k]; ok {
		switch x := v.(type) {
		case string:
			return x
		case float64:
			return strconv.FormatFloat(x, 'f', -1, 64)
		}
	}
	return ""
}

func pint(p map[string]any, k string, def int) int {
	if n, err := strconv.Atoi(pstr(p, k)); err == nil {
		return n
	}
	return def
}

var reHostPort = regexp.MustCompile(`^[A-Za-z0-9.\-:\[\]]+$`)

func (t *TaskRunner) safeExec(ctx context.Context, task agentproto.Task, progress func(int, string)) (result map[string]any, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("task panic: %v", r)
		}
	}()
	if t.execHook != nil {
		return t.execHook(ctx, task, progress)
	}
	return t.exec(ctx, task, progress)
}

func (t *TaskRunner) exec(ctx context.Context, task agentproto.Task, progress func(int, string)) (map[string]any, error) {
	p := task.Params
	switch task.Kind {
	case agentproto.TaskCoreInstall, agentproto.TaskCoreUninstall:
		return nil, fmt.Errorf("xray %s is built into the agent; upgrade the agent to change it", xrayrt.Version())
	case agentproto.TaskCoreRestart, agentproto.TaskCoreStart:
		if err := t.A.applier.StartCore(ctx); err != nil {
			return nil, err
		}
		return map[string]any{"instance_id": t.A.applier.CoreInstanceID()}, nil
	case agentproto.TaskCoreStop:
		return nil, t.A.applier.StopCore()
	case agentproto.TaskDNSDetect:
		env := DetectDNS(DNSDetectTimeout)
		t.A.applier.SetDNSEnv(ctx, env)
		return map[string]any{"status": env.Status, "sample_ips": env.SampleIPs}, nil
	case agentproto.TaskServiceReload:
		if pstr(p, "name") != "nginx" {
			return nil, errors.New("only the nginx service can be reloaded")
		}
		out, err := exec.CommandContext(ctx, "nginx", "-s", "reload").CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("%v: %s", err, out)
		}
		return nil, nil
	case agentproto.TaskNginxInstall:
		return nil, installPackage(ctx, "nginx", progress)
	case agentproto.TaskLogsTail:
		n := pint(p, "lines", 200)
		if n > 2000 {
			n = 2000
		}
		src := pstr(p, "source")
		var lines []string
		switch src {
		case "agent", "":
			lines = t.A.logs.last(n)
		case "xray":
			lines = tailFile(XrayLogPath(t.A.cfg.DataDir), n)
		default:
			return nil, errors.New("unknown log source")
		}
		return map[string]any{"lines": lines}, nil
	case agentproto.TaskSpeedtest:
		return speedtest(ctx, p, progress)
	case agentproto.TaskProbeEgress:
		return probeEgress(ctx, nil)
	case agentproto.TaskOutboundTest:
		return t.outboundTest(ctx, p, progress)
	case agentproto.TaskRealityProbe:
		return realityProbe(ctx, p)
	case agentproto.TaskTraceroute, agentproto.TaskMTR:
		target := pstr(p, "target")
		if !reHostPort.MatchString(target) || strings.HasPrefix(target, "-") {
			return nil, errors.New("invalid target")
		}
		bin, args := "traceroute", []string{"-n", "-w", "2", "-m", strconv.Itoa(min(pint(p, "max_hops", 20), 30)), target}
		if task.Kind == agentproto.TaskMTR {
			bin, args = "mtr", []string{"-n", "-r", "-c", "5", "-m", "30", target}
		}
		if _, err := exec.LookPath(bin); err != nil {
			return nil, fmt.Errorf("%s is not installed on this server", bin)
		}
		out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
		if err != nil && len(out) == 0 {
			return nil, err
		}
		return map[string]any{"output": string(out)}, nil
	case agentproto.TaskAgentUpgrade:
		return t.upgrade(ctx, p, progress)
	case agentproto.TaskAgentUninstall:
		return t.uninstall(ctx, progress)
	case agentproto.TaskPanelSwitch:
		progress(30, "checking "+pstr(p, "panel_url"))
		return t.A.conn.SwitchPanel(ctx, pstr(p, "panel_url"), pstr(p, "panel_pin"))
	}
	return nil, fmt.Errorf("task kind %q is not allowed", task.Kind)
}

func installPackage(ctx context.Context, pkg string, progress func(int, string)) error {
	if runtime.GOOS != "linux" {
		return errors.New("package installation is only supported on Linux")
	}
	type pm struct {
		bin  string
		args []string
	}
	for _, m := range []pm{{"apt-get", []string{"install", "-y", pkg}}, {"dnf", []string{"install", "-y", pkg}},
		{"yum", []string{"install", "-y", pkg}}, {"apk", []string{"add", pkg}}} {
		if _, err := exec.LookPath(m.bin); err != nil {
			continue
		}
		if m.bin == "apt-get" {
			progress(10, "apt-get update")
			exec.CommandContext(ctx, "apt-get", "update").Run()
		}
		progress(40, m.bin+" install "+pkg)
		cmd := exec.CommandContext(ctx, m.bin, m.args...)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s failed: %s", m.bin, tail(string(out), 800))
		}
		progress(100, pkg+" installed")
		return nil
	}
	return errors.New("no supported package manager found")
}

func tail(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// speedtest runs bounded measurements.
func speedtest(ctx context.Context, p map[string]any, progress func(int, string)) (map[string]any, error) {
	kind := pstr(p, "kind")
	target := pstr(p, "target")
	count := min(max(pint(p, "count", 5), 1), 20)
	switch kind {
	case "tcp_ping":
		if _, _, err := net.SplitHostPort(target); err != nil {
			return nil, errors.New("target must be host:port")
		}
		var lats []float64
		fails := 0
		for i := 0; i < count; i++ {
			start := time.Now()
			c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", target)
			if err != nil {
				fails++
				continue
			}
			lats = append(lats, float64(time.Since(start).Microseconds())/1000)
			c.Close()
			progress(10+80*i/count, "probe "+strconv.Itoa(i+1))
			time.Sleep(200 * time.Millisecond)
		}
		return latencyStats(lats, fails, count), nil
	case "icmp":
		return icmpPing(ctx, target, count)
	case "http", "https":
		if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
			return nil, errors.New("target must be an http(s) URL")
		}
		var lats []float64
		fails := 0
		hc := &http.Client{Timeout: 10 * time.Second}
		for i := 0; i < count; i++ {
			req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
			if err != nil {
				return nil, err
			}
			start := time.Now()
			resp, err := hc.Do(req)
			if err != nil {
				fails++
				continue
			}
			resp.Body.Close()
			lats = append(lats, float64(time.Since(start).Microseconds())/1000)
		}
		return latencyStats(lats, fails, count), nil
	case "download":
		if !strings.HasPrefix(target, "https://") && !strings.HasPrefix(target, "http://") {
			return nil, errors.New("target must be an http(s) URL")
		}
		limit := int64(pint(p, "max_bytes", 100<<20))
		if limit > 1<<30 {
			limit = 1 << 30
		}
		dur := time.Duration(min(pint(p, "max_seconds", 15), 60)) * time.Second
		cctx, cancel := context.WithTimeout(ctx, dur)
		defer cancel()
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		start := time.Now()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, limit))
		el := time.Since(start).Seconds()
		return map[string]any{"bytes": n, "seconds": el, "down_bps": int64(float64(n*8) / el)}, nil
	}
	return nil, fmt.Errorf("speed test kind %q is not supported by the agent", kind)
}

var (
	reICMPHost = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$|^[0-9a-fA-F:.]{2,45}$`)
	rePingTime = regexp.MustCompile(`time[=<]([0-9.]+) ?ms`)
)

// icmpPing pings a host (the system ping; host names and addresses only, no
// options can be passed through) and reports the round trips.
func icmpPing(ctx context.Context, host string, count int) (map[string]any, error) {
	host = strings.TrimSpace(host)
	if !reICMPHost.MatchString(host) || strings.HasPrefix(host, "-") {
		return nil, errors.New("target must be a host name or IP address")
	}
	cctx, cancel := context.WithTimeout(ctx, time.Duration(count*2+5)*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(cctx, "ping", "-n", "-c", strconv.Itoa(count), "-i", "0.3", "-W", "2", "--", host).CombinedOutput()
	var lats []float64
	for _, m := range rePingTime.FindAllStringSubmatch(string(out), -1) {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			lats = append(lats, v)
		}
	}
	if len(lats) == 0 && !strings.Contains(string(out), "PING") {
		return nil, errors.New("ping is not available on this server")
	}
	return latencyStats(lats, count-len(lats), count), nil
}

func latencyStats(l []float64, fails, total int) map[string]any {
	out := map[string]any{"samples": len(l), "loss_pct": float64(fails) * 100 / float64(total)}
	if len(l) == 0 {
		return out
	}
	var sum, mn, mx float64 = 0, l[0], l[0]
	for _, v := range l {
		sum += v
		mn, mx = min(mn, v), max(mx, v)
	}
	avg := sum / float64(len(l))
	var jit float64
	for i := 1; i < len(l); i++ {
		d := l[i] - l[i-1]
		if d < 0 {
			d = -d
		}
		jit += d
	}
	if len(l) > 1 {
		jit /= float64(len(l) - 1)
	}
	out["avg_ms"], out["min_ms"], out["max_ms"], out["jitter_ms"] = avg, mn, mx, jit
	return out
}

// probeEgress discovers the public egress IP (optionally through a dialer).
func probeEgress(ctx context.Context, hc *http.Client) (map[string]any, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	for _, u := range []string{"https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "curl/8")
		start := time.Now()
		resp, err := hc.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		resp.Body.Close()
		ip := strings.TrimSpace(string(b))
		if net.ParseIP(ip) != nil {
			return map[string]any{"egress_ip": ip, "latency_ms": time.Since(start).Milliseconds(), "source": u}, nil
		}
	}
	return nil, errors.New("egress IP detection failed")
}

// outboundTest runs a temporary embedded Xray with a loopback SOCKS inbound
// bound to one outbound (config compiled by the panel) and measures through
// it (see ProxyTest).
func (t *TaskRunner) outboundTest(ctx context.Context, p map[string]any, progress func(int, string)) (map[string]any, error) {
	return ProxyTest(ctx, p, progress)
}

// tailFile returns the last n lines of a file (at most the last 1 MiB), redacted.
func tailFile(path string, n int) []string {
	if n <= 0 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 1<<20 {
		f.Seek(st.Size()-1<<20, io.SeekStart)
	}
	b, _ := io.ReadAll(f)
	trimmed := strings.TrimRight(string(b), "\r\n")
	if trimmed == "" {
		return nil
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	for i, line := range lines {
		lines[i] = redact.String(strings.TrimRight(line, "\r"))
	}
	return lines
}

// socks5Dialer returns a minimal SOCKS5 CONNECT dialer (no auth, loopback only).
func socks5Dialer(proxy string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", proxy)
		if err != nil {
			return nil, err
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		defer c.SetDeadline(time.Time{})
		if _, err := c.Write([]byte{5, 1, 0}); err != nil {
			c.Close()
			return nil, err
		}
		b := make([]byte, 2)
		if _, err := io.ReadFull(c, b); err != nil || b[1] != 0 {
			c.Close()
			return nil, errors.New("socks5 handshake failed")
		}
		host, ps, _ := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(ps)
		req := []byte{5, 1, 0, 3, byte(len(host))}
		req = append(req, host...)
		req = append(req, byte(port>>8), byte(port))
		if _, err := c.Write(req); err != nil {
			c.Close()
			return nil, err
		}
		h := make([]byte, 4)
		if _, err := io.ReadFull(c, h); err != nil || h[1] != 0 {
			c.Close()
			return nil, errors.New("socks5 connect failed")
		}
		var skip int
		switch h[3] {
		case 1:
			skip = 4
		case 4:
			skip = 16
		case 3:
			l := make([]byte, 1)
			io.ReadFull(c, l)
			skip = int(l[0])
		}
		io.ReadFull(c, make([]byte, skip+2))
		return c, nil
	}
}

func validateUpgradeURL(rawURL, panelBase string) (fromPanel bool, err error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || u.User != nil {
		return false, errors.New("upgrade URL must be https or on the panel host")
	}
	var panelU *url.URL
	if panelBase != "" {
		panelU, _ = url.Parse(strings.TrimSpace(panelBase))
	}
	samePanel := panelU != nil && panelU.Host != "" && strings.EqualFold(u.Host, panelU.Host)
	switch {
	case samePanel && (u.Scheme == panelU.Scheme || u.Scheme == "https") && (u.Scheme == "http" || u.Scheme == "https"):
		return u.Scheme == panelU.Scheme, nil
	case u.Scheme == "https":
		return false, nil
	default:
		return false, errors.New("upgrade URL must be https or on the panel host")
	}
}

func externalHTTPSClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 40 * time.Second,
		},
	}
}

// upgrade replaces the agent binary after verifying its checksum; systemd
// restarts the service. The previous binary is kept for manual rollback.
func (t *TaskRunner) upgrade(ctx context.Context, p map[string]any, progress func(int, string)) (map[string]any, error) {
	rawURL, want := strings.TrimSpace(pstr(p, "url")), strings.ToLower(pstr(p, "sha256"))
	panelBase := ""
	if t.A != nil {
		if t.A.conn != nil {
			panelBase = t.A.conn.panelBase()
		}
		if panelBase == "" && t.A.cfg != nil {
			panelBase = t.A.cfg.PanelURL
		}
	}
	fromPanel, err := validateUpgradeURL(rawURL, panelBase)
	if err != nil {
		return nil, err
	}
	if len(want) != 64 {
		return nil, errors.New("sha256 is required")
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// run again after a restart (the task is resent when the agent comes
	// back): the new binary may already be in place
	if fileSHA256(self) == want {
		progress(100, "already installed")
		return map[string]any{"restart": false, "already": true}, nil
	}
	progress(10, "downloading")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	hc := externalHTTPSClient()
	if fromPanel && t.A != nil && t.A.conn != nil {
		hc = t.A.conn.httpClient()
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("download HTTP %d", resp.StatusCode)
	}
	// straight to disk, hashed on the way: holding the whole binary in memory
	// next to Xray can get the agent killed on a small server
	tmp := self + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 200<<20))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		os.Remove(tmp)
		return nil, errors.New("checksum mismatch")
	}
	progress(70, "installing")
	// the checksum proves it is the release file; that it is built for this
	// machine is read from its header. (Running it here, as before, started a
	// second copy next to Xray, which a small server could not hold.)
	if err := checkExecutable(tmp); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	os.Remove(self + ".old")
	if err := os.Rename(self, self+".old"); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, self); err != nil {
		os.Rename(self+".old", self)
		return nil, err
	}
	progress(100, "installed; restarting")
	go func() {
		time.Sleep(2 * time.Second)
		if t.A != nil {
			cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			t.A.collect(cctx)
			t.A.flushSpool(cctx)
			cancel()
			time.Sleep(200 * time.Millisecond)
		}
		os.Exit(0) // systemd restarts the new binary; on failure the unit can be pointed back to .old
	}()
	return map[string]any{"restart": true}, nil
}

// checkExecutable checks that a file is a Linux executable for this CPU.
func checkExecutable(p string) error {
	f, err := elf.Open(p)
	if err != nil {
		return fmt.Errorf("new binary is not a Linux executable: %v", err)
	}
	defer f.Close()
	want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64, "386": elf.EM_386, "arm": elf.EM_ARM,
		"riscv64": elf.EM_RISCV, "loong64": elf.EM_LOONGARCH, "s390x": elf.EM_S390, "ppc64le": elf.EM_PPC64, "mips64le": elf.EM_MIPS}[runtime.GOARCH]
	if want != 0 && f.Machine != want {
		return fmt.Errorf("new binary is built for %v, this server is %s", f.Machine, runtime.GOARCH)
	}
	if f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return fmt.Errorf("new binary is not an executable (%v)", f.Type)
	}
	return nil
}
