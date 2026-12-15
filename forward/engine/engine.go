// Package engine is the Go userspace TCP/UDP forwarding engine run by the
// agent. Rules are applied as a diff: unchanged rules keep their listeners and
// connections; a failed apply restores the previous rule set.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
	"github.com/qixishunzi/Mahiru-Agent/balancer"
)

// Engine runs forward rules.
type Engine struct {
	mu        sync.Mutex
	rules     map[string]*rule
	draining  map[*rule]struct{}
	harvested map[string]agentproto.TrafficItem
	// OnHealth receives probe results (for reporting to the panel).
	OnHealth func([]agentproto.HealthResult)
	// Dial is overridable for tests.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// New creates an engine.
func New() *Engine {
	d := &net.Dialer{KeepAlive: 30 * time.Second}
	return &Engine{rules: map[string]*rule{}, draining: map[*rule]struct{}{}, harvested: map[string]agentproto.TrafficItem{}, Dial: d.DialContext}
}

type rule struct {
	spec         agentproto.ForwardRule
	specJSON     string
	eng          *Engine
	listenCtx    context.Context
	listenCancel context.CancelFunc
	ctx          context.Context
	cancel       context.CancelFunc
	tcpLns       []net.Listener
	udpConns     []*net.UDPConn
	lbs          []*balancer.Balancer // one per port offset (shared targets)
	targets      []*balancer.Target
	allow        []netip.Prefix
	deny         []netip.Prefix
	upLim        *rate.Limiter
	downLim      *rate.Limiter
	conns        atomic.Int64
	up, down     atomic.Int64 // bytes since last collect
	newConns     atomic.Int64
	remain       atomic.Int64 // quota remaining (-1 unlimited)
	rateUp       atomic.Int64
	rateDown     atomic.Int64
	lastAt       time.Time
	listenErr    string
	wg           sync.WaitGroup
}

// Validate checks rules without applying them.
func Validate(rules []agentproto.ForwardRule) error {
	seen := map[string]string{}
	for _, r := range rules {
		if r.ID == "" {
			return errors.New("forward rule without id")
		}
		if r.Engine != "" && r.Engine != "userspace" {
			continue // other engines validated by their own appliers
		}
		host, port, err := splitListen(r.Listen)
		if err != nil {
			return fmt.Errorf("rule %s: %w", r.ID, err)
		}
		n := r.PortCount
		if n <= 0 {
			n = 1
		}
		if port+n-1 > 65535 {
			return fmt.Errorf("rule %s: port range exceeds 65535", r.ID)
		}
		for i := 0; i < n; i++ {
			for _, proto := range protos(r.Protocol) {
				k := proto + "|" + host + "|" + strconv.Itoa(port+i)
				if other, ok := seen[k]; ok {
					return fmt.Errorf("rule %s: listen %s/%d conflicts with rule %s", r.ID, proto, port+i, other)
				}
				seen[k] = r.ID
			}
		}
		if len(r.Targets) == 0 {
			return fmt.Errorf("rule %s: no targets", r.ID)
		}
		for _, t := range r.Targets {
			if _, _, err := net.SplitHostPort(t.Address); err != nil {
				return fmt.Errorf("rule %s: invalid target %q", r.ID, t.Address)
			}
		}
		for _, c := range append(append([]string{}, r.ACL.Allow...), r.ACL.Deny...) {
			if _, err := parsePrefix(c); err != nil {
				return fmt.Errorf("rule %s: invalid ACL entry %q", r.ID, c)
			}
		}
		if r.ProxyProtocol != 0 && r.ProxyProtocol != 1 && r.ProxyProtocol != 2 {
			return fmt.Errorf("rule %s: proxy protocol must be 0, 1 or 2", r.ID)
		}
	}
	return nil
}

func protos(p string) []string {
	switch p {
	case "udp":
		return []string{"udp"}
	case "both":
		return []string{"tcp", "udp"}
	}
	return []string{"tcp"}
}

func splitListen(s string) (string, int, error) {
	host, ps, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, fmt.Errorf("invalid listen address %q", s)
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid listen port %q", ps)
	}
	return host, port, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Apply replaces the running rule set (userspace rules only). On failure the
// previous rule set is restored and the error returned.
func (e *Engine) Apply(rules []agentproto.ForwardRule) error {
	var mine []agentproto.ForwardRule
	for _, r := range rules {
		if r.Engine == "" || r.Engine == "userspace" {
			mine = append(mine, r)
		}
	}
	if err := Validate(mine); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	want := map[string]agentproto.ForwardRule{}
	for _, r := range mine {
		want[r.ID] = r
	}
	type quotaChange struct {
		r         *rule
		oldSpec   int64
		oldRemain int64
	}
	var quotaChanges []quotaChange
	var stopped []*rule
	for id, cur := range e.rules {
		w, ok := want[id]
		if ok && specKey(w) == cur.specJSON {
			if w.QuotaBytes != cur.spec.QuotaBytes {
				quotaChanges = append(quotaChanges, quotaChange{r: cur, oldSpec: cur.spec.QuotaBytes, oldRemain: cur.remain.Load()})
				cur.setQuota(w.QuotaBytes)
				cur.spec.QuotaBytes = w.QuotaBytes
			}
			delete(want, id) // unchanged (or quota updated in place)
			continue
		}
		cur.stopListening()
		e.harvestRuleLocked(cur)
		delete(e.rules, id)
		stopped = append(stopped, cur)
	}
	var started []*rule
	for _, spec := range want {
		r, err := e.start(spec)
		if err != nil {
			// rollback: restore in-place quota edits, stop what we started, restart what we stopped
			for _, qc := range quotaChanges {
				qc.r.spec.QuotaBytes = qc.oldSpec
				qc.r.remain.Store(qc.oldRemain)
			}
			for _, s := range started {
				s.stopListening()
				s.cancel()
				e.harvestRuleLocked(s)
				delete(e.rules, s.spec.ID)
			}
			for _, s := range stopped {
				if r2, err2 := e.start(s.spec); err2 == nil {
					e.rules[r2.spec.ID] = r2
				} else {
					slog.Error("forward rollback failed", "rule", s.spec.ID, "err", err2)
				}
				e.draining[s] = struct{}{}
				go e.drainAndHarvest(s, drainTimeout(s.spec))
			}
			return fmt.Errorf("rule %s: %w", spec.ID, err)
		}
		e.rules[spec.ID] = r
		started = append(started, r)
	}
	// stopped rules: let existing connections drain in the background without losing counters
	for _, s := range stopped {
		e.draining[s] = struct{}{}
		go e.drainAndHarvest(s, drainTimeout(s.spec))
	}
	return nil
}

func drainTimeout(r agentproto.ForwardRule) time.Duration {
	if r.LB.DrainSec > 0 {
		return time.Duration(r.LB.DrainSec) * time.Second
	}
	return 5 * time.Minute
}

func specKey(r agentproto.ForwardRule) string {
	r.QuotaBytes = 0
	b, _ := json.Marshal(r)
	return string(b)
}

func (r *rule) setQuota(quotaBytes int64) {
	if quotaBytes > 0 {
		r.remain.Store(quotaBytes)
	} else {
		r.remain.Store(-1)
	}
}

func (e *Engine) start(spec agentproto.ForwardRule) (*rule, error) {
	listenCtx, listenCancel := context.WithCancel(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	r := &rule{spec: spec, specJSON: specKey(spec), eng: e, listenCtx: listenCtx, listenCancel: listenCancel, ctx: ctx, cancel: cancel, lastAt: time.Now()}
	for _, t := range spec.Targets {
		r.targets = append(r.targets, balancer.NewTarget(t.Address, t.Weight, t.Backup))
	}
	r.lbs = []*balancer.Balancer{balancer.New(spec.Strategy, r.targets, spec.LB.HysteresisPct)}
	for _, a := range spec.ACL.Allow {
		p, _ := parsePrefix(a)
		r.allow = append(r.allow, p)
	}
	for _, d := range spec.ACL.Deny {
		p, _ := parsePrefix(d)
		r.deny = append(r.deny, p)
	}
	if spec.SpeedLimitBps > 0 {
		bytesPerSec := spec.SpeedLimitBps / 8
		burst := int(bytesPerSec / 10)
		if burst < 64<<10 {
			burst = 64 << 10
		}
		r.upLim = rate.NewLimiter(rate.Limit(bytesPerSec), burst)
		r.downLim = rate.NewLimiter(rate.Limit(bytesPerSec), burst)
	}
	r.setQuota(spec.QuotaBytes)
	host, port, _ := splitListen(spec.Listen)
	n := spec.PortCount
	if n <= 0 {
		n = 1
	}
	for i := 0; i < n; i++ {
		addr := net.JoinHostPort(host, strconv.Itoa(port+i))
		for _, proto := range protos(spec.Protocol) {
			if proto == "tcp" {
				ln, err := net.Listen("tcp", addr)
				if err != nil {
					r.stopListening()
					r.cancel()
					return nil, err
				}
				r.tcpLns = append(r.tcpLns, ln)
				r.wg.Add(1)
				go r.acceptLoop(ln, i)
			} else {
				ua, err := net.ResolveUDPAddr("udp", addr)
				if err != nil {
					r.stopListening()
					r.cancel()
					return nil, err
				}
				uc, err := net.ListenUDP("udp", ua)
				if err != nil {
					r.stopListening()
					r.cancel()
					return nil, err
				}
				r.udpConns = append(r.udpConns, uc)
				r.wg.Add(1)
				go r.udpLoop(uc, i)
			}
		}
	}
	if spec.HealthCheck.Enabled {
		go r.healthLoop()
	}
	return r, nil
}

func (r *rule) stopListening() {
	r.listenCancel()
	for _, ln := range r.tcpLns {
		ln.Close()
	}
	for _, uc := range r.udpConns {
		uc.Close()
	}
}

func (r *rule) drain(timeout time.Duration) {
	done := make(chan struct{})
	go func() { r.wg.Wait(); close(done) }()
	select {
	case <-done:
		r.cancel()
	case <-time.After(timeout):
		r.cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

func (e *Engine) harvestRuleLocked(r *rule) {
	up, down, nc := r.up.Swap(0), r.down.Swap(0), r.newConns.Swap(0)
	if up == 0 && down == 0 && nc == 0 {
		return
	}
	if e.harvested == nil {
		e.harvested = map[string]agentproto.TrafficItem{}
	}
	it := e.harvested[r.spec.ID]
	it.Kind = agentproto.ItemForward
	it.ID = r.spec.ID
	it.Up += up
	it.Down += down
	it.Conns += nc
	e.harvested[r.spec.ID] = it
}

func (e *Engine) drainAndHarvest(r *rule, timeout time.Duration) {
	r.drain(timeout)
	e.mu.Lock()
	e.harvestRuleLocked(r)
	delete(e.draining, r)
	e.mu.Unlock()
}

// Close stops every rule immediately after harvesting counters.
func (e *Engine) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for id, r := range e.rules {
		r.stopListening()
		r.cancel()
		e.harvestRuleLocked(r)
		delete(e.rules, id)
	}
	for r := range e.draining {
		r.cancel()
		e.harvestRuleLocked(r)
	}
}

func (r *rule) allowed(addr net.Addr) bool {
	var ip netip.Addr
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip, _ = netip.AddrFromSlice(a.IP)
	case *net.UDPAddr:
		ip, _ = netip.AddrFromSlice(a.IP)
	default:
		return false
	}
	ip = ip.Unmap()
	for _, p := range r.deny {
		if p.Contains(ip) {
			return false
		}
	}
	if len(r.allow) == 0 {
		return true
	}
	for _, p := range r.allow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// targetAddr returns the dial address for a port offset.
func targetAddr(base string, offset int) string {
	if offset == 0 {
		return base
	}
	h, p, err := net.SplitHostPort(base)
	if err != nil {
		return base
	}
	n, _ := strconv.Atoi(p)
	return net.JoinHostPort(h, strconv.Itoa(n+offset))
}

func (r *rule) quotaExhausted() bool {
	q := r.remain.Load()
	return q == 0
}

func (r *rule) consume(n int64) {
	for {
		q := r.remain.Load()
		if q < 0 {
			return
		}
		nq := q - n
		if nq < 0 {
			nq = 0
		}
		if r.remain.CompareAndSwap(q, nq) {
			return
		}
	}
}

// Status returns the runtime status of every rule.
func (e *Engine) Status() []agentproto.ForwardRuleStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]agentproto.ForwardRuleStatus, 0, len(e.rules))
	for _, r := range e.rules {
		st := agentproto.ForwardRuleStatus{ID: r.spec.ID, Listening: true, Conns: int(r.conns.Load()),
			RxRate: r.rateUp.Load(), TxRate: r.rateDown.Load(), Error: r.listenErr}
		for _, t := range r.targets {
			st.Targets = append(st.Targets, agentproto.TargetHealth{Addr: t.Addr, Healthy: t.Healthy(), LatencyMs: int(t.Latency()),
				Fails: t.Fails(), Active: int(t.Active())})
		}
		out = append(out, st)
	}
	return out
}

// Collect returns traffic deltas since the last call and updates rates.
func (e *Engine) Collect() []agentproto.TrafficItem {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for r := range e.draining {
		e.harvestRuleLocked(r)
	}
	for _, r := range e.rules {
		up, down, nc := r.up.Swap(0), r.down.Swap(0), r.newConns.Swap(0)
		if el := now.Sub(r.lastAt).Seconds(); el > 0 {
			r.rateUp.Store(int64(float64(up) / el))
			r.rateDown.Store(int64(float64(down) / el))
		}
		r.lastAt = now
		if up == 0 && down == 0 && nc == 0 {
			continue
		}
		if e.harvested == nil {
			e.harvested = map[string]agentproto.TrafficItem{}
		}
		it := e.harvested[r.spec.ID]
		it.Kind = agentproto.ItemForward
		it.ID = r.spec.ID
		it.Up += up
		it.Down += down
		it.Conns += nc
		e.harvested[r.spec.ID] = it
	}
	if len(e.harvested) == 0 {
		return nil
	}
	out := make([]agentproto.TrafficItem, 0, len(e.harvested))
	for _, it := range e.harvested {
		out = append(out, it)
	}
	e.harvested = map[string]agentproto.TrafficItem{}
	return out
}
