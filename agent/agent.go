package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agent/limiter"
	"github.com/qixishunzi/Mahiru-Agent/agent/trafficmon"
	"github.com/qixishunzi/Mahiru-Agent/agent/xrayrt"
	"github.com/qixishunzi/Mahiru-Agent/agentproto"
	"github.com/qixishunzi/Mahiru-Agent/forward/engine"
)

// Version is set by the command at build time.
var Version = "dev"

// Agent ties all agent subsystems together.
type Agent struct {
	cfg   *Config
	conn  *Conn
	xr    *xrayrt.Runtime
	lim   *limiter.Limiter
	mon   *trafficmon.Recorder // traffic monitoring (records only while switched on)
	monOn atomic.Bool          // traffic monitoring switched on
	// liveUntil (unix nanoseconds): the panel watches live until then, so
	// heartbeats go out every few seconds with the traffic not yet in a batch
	liveUntil atomic.Int64
	// pendMu keeps a heartbeat's pending traffic and a traffic batch apart:
	// the panel then never sees the same bytes in both, or in neither
	pendMu  sync.Mutex
	fwd     *engine.Engine
	applier *Applier
	guard   *Guard
	spool   *Spool
	sampler *Sampler
	tasks   *TaskRunner
	logs    *lineBuffer
	bootID  string

	capMu sync.Mutex
	caps  agentproto.ServerCapabilities

	settingsMu sync.Mutex
	settings   agentproto.AgentSettings

	sentMu    sync.Mutex
	sent      map[string]sentBatch
	budgetSeq uint64

	applyMu sync.Mutex
	ifPrev  map[string][2]uint64

	usageMu   sync.Mutex
	usageLast bool // the previous usage report listed someone
}

type sentBatch struct {
	at        time.Time
	budgetSeq uint64
}

// New creates an agent from its config.
func New(cfg *Config, logs *lineBuffer) (*Agent, error) {
	conn, err := NewConn(cfg)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 6)
	rand.Read(b)
	a := &Agent{cfg: cfg, conn: conn, xr: xrayrt.New(), lim: limiter.New(), mon: trafficmon.New(0), fwd: engine.New(), guard: NewGuard(), sampler: &Sampler{},
		logs: logs, bootID: hex.EncodeToString(b), sent: map[string]sentBatch{},
		settings: agentproto.AgentSettings{HeartbeatSec: 10, CollectSec: 10, ReportSec: 30}}
	a.spool, err = OpenSpool(filepath.Join(cfg.DataDir, "spool"), cfg.ServerID, a.bootID)
	if err != nil {
		return nil, err
	}
	xrayrt.SetAdmitter(a.lim.Admit)
	a.applier = NewApplier(cfg.DataDir, a.xr, a.fwd, NewSystem(), a.guard)
	a.applier.OnAccess = a.applyLimits
	a.applier.Geo = conn.FetchGeo
	a.tasks = newTaskRunner(a)
	a.guard.LastContact = conn.LastContact
	a.guard.Connected = conn.Connected
	a.guard.OnChange = func(blocked map[string]bool) {
		slog.Info("access restrictions changed", "blocked", len(blocked))
		a.lim.SetBlocked(blocked) // live connections stop at once
		if !a.applier.ReblockSuppressed() {
			go a.applier.Reblock(context.Background())
		}
	}
	a.fwd.OnHealth = func(rs []agentproto.HealthResult) {
		a.conn.Send(agentproto.TypeHealth, agentproto.HealthReport{Results: rs})
	}
	conn.Handler = a.handle
	conn.Hello = a.hello
	return a, nil
}

// Run blocks until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	a.refreshCapabilities()
	// before the restored configuration starts: DNS auto mode needs it
	a.applier.SetDNSEnv(ctx, DetectDNS(DNSDetectTimeout))
	if err := a.applier.Restore(ctx); err != nil {
		slog.Error("restoring last configuration failed", "err", err)
	}
	// the restored configuration's settings (traffic monitoring, intervals):
	// the panel resends a bundle only when it changed
	if cur := a.applier.Current(); cur != nil {
		a.applySettings(cur.Settings)
	}
	connDone := make(chan struct{})
	go func() {
		defer close(connDone)
		a.conn.Run(ctx)
	}()
	// the loops are waited for on the way out: a collect or spool flush still
	// running would race the final collect below (and write after Run returned)
	var loops sync.WaitGroup
	for _, l := range []struct {
		every func() time.Duration
		fn    func(context.Context)
	}{
		{func() time.Duration {
			if a.live() {
				return LiveHeartbeatEvery
			}
			return time.Duration(a.getSettings().HeartbeatSec) * time.Second
		}, a.heartbeat},
		{func() time.Duration { return time.Duration(a.getSettings().CollectSec) * time.Second }, a.collect},
		{func() time.Duration {
			if a.live() {
				return LiveHeartbeatEvery
			}
			return 5 * time.Second
		}, a.flushSpool},
		// expiry ends connections within a second (a cheap pass over the identities)
		{func() time.Duration { return time.Second }, func(ctx context.Context) {
			now := time.Now()
			a.lim.SetOffline(a.guard.OfflineBudgetActive(now))
			a.guard.Evaluate(now)
			a.lim.ExpireCluster()
			a.lim.AutoTick()
		}},
		{func() time.Duration { return UsageEvery }, a.shipUsage},
		{func() time.Duration { return 2 * time.Second }, a.shipLogs},
		{func() time.Duration { return LiveEvery }, a.shipLive},
		{func() time.Duration { return DNSCheckEvery }, func(ctx context.Context) {
			a.applier.CheckDNSEnv(ctx, DetectDNS(DNSDetectTimeout))
		}},
	} {
		loops.Add(1)
		go func() {
			defer loops.Done()
			a.loop(ctx, l.every, l.fn)
		}()
	}
	<-ctx.Done()
	slog.Info("agent stopping; proxy cores keep the last configuration until restart")
	loops.Wait()
	select { // a task being handled finishes first (bounded: stopping must not hang)
	case <-connDone:
	case <-time.After(10 * time.Second):
		slog.Warn("panel connection still busy; stopping anyway")
	}
	a.collect(context.Background()) // final counters into the spool
	a.fwd.Close()
	a.xr.Stop()
	return nil
}

// applyLimits installs the panel's speed / connection / device limits on the
// embedded core (live, no restart).
func (a *Agent) applyLimits(acc agentproto.Access) {
	a.lim.SetLimits(acc.Limits.Users, acc.Limits.Nodes)
	a.lim.SetAuto(acc.Limits.Auto)
	if a.conn != nil && a.conn.Connected() && len(acc.Limits.Users) > 0 {
		go a.shipUsage(context.Background())
	}
	// traffic budgets are enforced live, byte by byte (the guard checks them
	// only when traffic is collected)
	if !acc.Policy.Enforce {
		a.lim.SetBudgets(nil)
		a.lim.SetOfflineBudget(0)
		return
	}
	a.lim.SetOfflineBudget(acc.Policy.OfflineBudgetBytes)
	a.lim.SetOffline(a.guard.OfflineBudgetActive(time.Now()))
	budgets := make(map[string]int64, len(acc.Identities))
	for _, id := range acc.Identities {
		budgets[id.Identity] = id.BudgetBytes
	}
	a.sentMu.Lock()
	a.budgetSeq++
	a.lim.SetBudgets(budgets)
	a.sentMu.Unlock()
}

func (a *Agent) getSettings() agentproto.AgentSettings {
	a.settingsMu.Lock()
	defer a.settingsMu.Unlock()
	s := a.settings
	if s.HeartbeatSec < 3 {
		s.HeartbeatSec = 10
	}
	if s.CollectSec < 3 {
		s.CollectSec = 10
	}
	return s
}

// loop runs fn every every(). It looks at least once a second, so a shorter
// interval (live watching) takes effect at once instead of after a long wait.
func (a *Agent) loop(ctx context.Context, every func() time.Duration, fn func(context.Context)) {
	last := time.Now()
	for {
		wait := every()
		if wait > time.Second {
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if time.Since(last) < every() {
			continue
		}
		last = time.Now()
		func() {
			defer func() {
				if r := recover(); r != nil {
					slog.Error("agent loop panic", "panic", r)
				}
			}()
			fn(ctx)
		}()
	}
}

func have2(bin string) bool { _, err := exec.LookPath(bin); return err == nil }

func (a *Agent) refreshCapabilities() {
	c := agentproto.ServerCapabilities{Cores: map[string]agentproto.CoreCapability{
		"xray": {Installed: true, Version: xrayrt.Version(), Embedded: true}}, XrayManage: true}
	// what the kernel allows, not only the installed tools: a container
	// (LXC, OpenVZ…) often has nft or wg without the rights or modules
	c.Nftables = have2("nft") && exec.Command("nft", "list", "tables").Run() == nil
	c.TC = have2("tc") && exec.Command("tc", "qdisc", "show", "dev", "lo").Run() == nil
	c.WireGuard = have2("wg") && wireGuardWorks()
	c.Systemd = have2("systemctl") && dirExists("/run/systemd/system")
	switch {
	case c.Systemd:
		c.Init = "systemd"
	case have2("openrc-run") || fileExists("/sbin/openrc-run"):
		c.Init = "openrc"
	}
	c.Container = containerKind()
	c.Traceroute = have2("traceroute")
	c.MTR = have2("mtr")
	if have2("nginx") {
		if out, err := exec.Command("nginx", "-v").CombinedOutput(); err == nil {
			c.Nginx = strings.TrimSpace(strings.TrimPrefix(string(out), "nginx version: "))
		} else {
			c.Nginx = "installed"
		}
	}
	for _, pm := range []string{"apt-get", "dnf", "yum", "apk"} {
		if have2(pm) {
			c.PackageMgr = pm
			break
		}
	}
	c.Root = isRoot()
	c.ForwardEngines = []string{"userspace"}
	if c.Nftables && runtime.GOOS == "linux" {
		c.ForwardEngines = append(c.ForwardEngines, "nftables")
	}
	for _, it := range HostInfo().Interfaces {
		for _, ad := range it.Addresses {
			if strings.Contains(ad, ":") && !strings.HasPrefix(ad, "fe80") {
				c.IPv6 = true
			}
		}
	}
	a.capMu.Lock()
	a.caps = c
	a.capMu.Unlock()
}

func (a *Agent) hello() agentproto.Envelope {
	rev, dig := a.applier.Applied()
	a.capMu.Lock()
	caps := a.caps
	a.capMu.Unlock()
	h := agentproto.Hello{AgentVersion: Version, Proto: agentproto.Proto, BootID: a.bootID, BinarySHA256: binarySum(), AppliedRevision: rev,
		AppliedDigest: dig, Capabilities: caps, Host: HostInfo(), PendingBatches: a.spool.Count()}
	env, _ := agentproto.NewEnvelope(agentproto.TypeHello, "hello-"+a.bootID, h)
	// resend everything pending after reconnecting while preserving the original
	// budgetSeq of batches that were already in flight before a budget refresh
	a.sentMu.Lock()
	for id, sb := range a.sent {
		sb.at = time.Time{}
		a.sent[id] = sb
	}
	a.sentMu.Unlock()
	return env
}

func (a *Agent) handle(env agentproto.Envelope) {
	switch env.Type {
	case agentproto.TypeDesired:
		var b agentproto.Bundle
		if env.Decode(&b) != nil {
			return
		}
		go func() {
			a.applyMu.Lock()
			defer a.applyMu.Unlock()
			a.applySettings(b.Settings)
			slog.Info("applying desired state", "revision", b.Revision)
			rep := a.applier.Apply(context.Background(), &b)
			if rep.Status != agentproto.StatusApplied {
				slog.Error("desired state not applied", "revision", b.Revision, "status", rep.Status, "stage", rep.Stage, "err", rep.Error)
			}
			a.conn.Send(agentproto.TypeStateReport, rep)
		}()
	case agentproto.TypeAccess:
		var acc agentproto.Access
		if env.Decode(&acc) == nil {
			if a.applier != nil {
				a.applier.ApplyAccess(context.Background(), acc)
			} else {
				a.guard.SetAccess(acc)
				a.applyLimits(acc)
			}
		}
	case agentproto.TypeCluster:
		var c agentproto.ClusterLimits
		if env.Decode(&c) == nil {
			a.lim.SetCluster(c)
		}
	case agentproto.TypeTask:
		var t agentproto.Task
		if env.Decode(&t) != nil {
			return
		}
		if !agentproto.ValidTaskKind(t.Kind) {
			a.conn.Send(agentproto.TypeTaskResult, agentproto.TaskResult{TaskID: t.TaskID, Status: agentproto.TaskFailed, Error: "task kind not allowed"})
			return
		}
		a.tasks.Run(t)
	case agentproto.TypeTaskCancel:
		var m map[string]string
		if env.Decode(&m) == nil {
			a.tasks.Cancel(m["task_id"])
		}
	case agentproto.TypeAck:
		var ack agentproto.Ack
		if env.Decode(&ack) == nil && ack.Error == "" {
			a.ackBatch(ack.Ref)
		}
	case agentproto.TypeLiveWatch:
		var w agentproto.LiveWatch
		if env.Decode(&w) == nil && w.Seconds > 0 {
			a.liveUntil.Store(time.Now().Add(time.Duration(min(w.Seconds, 60)) * time.Second).UnixNano())
		}
	case agentproto.TypeCredRotate:
		var m agentproto.CredentialRotate
		if env.Decode(&m) == nil && m.NewCredential != "" {
			ack := agentproto.Ack{Ref: "credential_rotate"}
			if err := a.conn.UpdateCredential(m.NewCredential); err != nil {
				ack.Error = err.Error()
			}
			a.conn.Send(agentproto.TypeAck, ack)
		}
	}
}

// coreStatus reports the embedded Xray.
func (a *Agent) coreStatus() []agentproto.CoreStatus {
	id := a.applier.CoreInstanceID()
	st := a.xr.Status()
	return []agentproto.CoreStatus{{InstanceID: id, Kind: "xray", Version: xrayrt.Version(), Running: st.Running,
		Since: st.Since, Error: st.Error, Restarts: st.Restarts, Stopped: a.applier.CoreStopped()}}
}

// LiveHeartbeatEvery is how often heartbeats (and spool flushes) go out while the
// panel watches live.
const LiveHeartbeatEvery = 3 * time.Second

// live reports whether the panel watches live now (LiveWatch).
func (a *Agent) live() bool { return time.Now().UnixNano() < a.liveUntil.Load() }

func (a *Agent) heartbeat(ctx context.Context) {
	m, ifs := a.sampler.Sample()
	hb := agentproto.Heartbeat{Metrics: m, Cores: a.coreStatus(), Forward: a.fwd.Status(), Interfaces: ifs,
		OnlineIPs: a.lim.Online(), Online: a.lim.OnlineUsers(), Offline: a.guard.OfflineMode(time.Now())}
	if env := a.applier.DNSEnv(); env.Status != "" {
		hb.DNS = &env
	}
	if a.live() {
		a.pendMu.Lock()
		defer a.pendMu.Unlock()
		for ident, t := range a.xr.PeekUsers() {
			if strings.HasPrefix(ident, "l.") {
				continue // forward links are not user traffic
			}
			if hb.Pending == nil {
				hb.Pending = map[string]agentproto.PendingTraffic{}
			}
			hb.Pending[ident] = agentproto.PendingTraffic{Up: t.Up, Down: t.Down}
		}
	}
	if a.conn.Connected() {
		a.conn.Send(agentproto.TypeHeartbeat, hb)
	}
}

// applySettings takes a bundle's agent settings.
func (a *Agent) applySettings(st agentproto.AgentSettings) {
	if st.HeartbeatSec > 0 {
		a.settingsMu.Lock()
		a.settings = st
		a.settingsMu.Unlock()
	}
	a.setTrafficMonitor(st.TrafficMonitor)
}

// setTrafficMonitor switches recording of user connection destinations.
func (a *Agent) setTrafficMonitor(on bool) {
	a.monOn.Store(on)
	if on {
		a.lim.SetRecorder(a.mon)
		return
	}
	a.lim.SetRecorder(nil)
}

// LiveEvery is how often the open connections are sent while traffic
// monitoring is on; MaxLive caps one list (largest first).
const (
	LiveEvery = 5 * time.Second
	MaxLive   = 300
)

// shipLive sends the open user connections (流量监听 实时).
func (a *Agent) shipLive(ctx context.Context) {
	if !a.monOn.Load() || !a.conn.Connected() {
		return
	}
	var list []agentproto.LiveConn
	a.lim.Live(func(c limiter.Live) {
		r := c.Route
		list = append(list, agentproto.LiveConn{ID: c.ID, Identity: c.Identity, Source: c.IP, Host: r.Host, Port: r.Port,
			Network: r.Network, Protocol: r.Protocol, Inbound: r.InboundTag, Outbound: r.OutboundTag, Start: c.Start.Unix(), Up: c.Up, Down: c.Down})
	})
	total := len(list)
	sort.Slice(list, func(i, j int) bool { return list[i].Up+list[i].Down > list[j].Up+list[j].Down })
	if len(list) > MaxLive {
		list = list[:MaxLive]
	}
	a.conn.Send(agentproto.TypeLiveConns, agentproto.LiveConns{At: time.Now().Unix(), Total: total, Conns: list})
}

func (a *Agent) ackBatch(batchID string) {
	b := a.spool.Ack(batchID)
	var reported map[string]int64
	if b != nil {
		reported = map[string]int64{}
		for _, it := range b.Items {
			if it.Kind == agentproto.ItemIdentity && it.Up+it.Down > 0 {
				reported[it.ID] += it.Up + it.Down
			}
		}
	}
	a.sentMu.Lock()
	sb, wasSent := a.sent[batchID]
	delete(a.sent, batchID)
	afterBudget := wasSent && sb.budgetSeq < a.budgetSeq
	if len(reported) > 0 {
		if afterBudget {
			a.lim.AckedAfterBudget(reported)
		} else {
			a.lim.ReportedBytes(reported)
		}
	}
	a.sentMu.Unlock()
	if len(reported) > 0 {
		a.guard.Acked(reported)
	}
}

// collect gathers counter deltas into the spool.

func (a *Agent) collect(ctx context.Context) {
	start := time.Now().Add(-time.Duration(a.getSettings().CollectSec) * time.Second)
	var items []agentproto.TrafficItem
	a.pendMu.Lock()
	defer a.pendMu.Unlock()
	users, inbounds, outbounds := a.xr.TakeStats()
	for ident, c := range users {
		kind := agentproto.ItemIdentity
		if strings.HasPrefix(ident, "l.") {
			kind = agentproto.ItemLink
			ident = strings.TrimPrefix(ident, "l.")
		}
		items = append(items, agentproto.TrafficItem{Kind: kind, ID: ident, Up: c.Up, Down: c.Down})
	}
	for tag, c := range inbounds {
		items = append(items, agentproto.TrafficItem{Kind: "inbound", ID: tag, Up: c.Up, Down: c.Down})
	}
	for tag, c := range outbounds {
		items = append(items, agentproto.TrafficItem{Kind: "outbound", ID: tag, Up: c.Up, Down: c.Down})
	}
	items = append(items, a.fwd.Collect()...)
	// interface deltas (with counter reset detection)
	if cur := IfaceCounters(); cur != nil {
		if a.ifPrev != nil {
			for name, c := range cur {
				p, ok := a.ifPrev[name]
				if !ok || c[0] < p[0] || c[1] < p[1] {
					continue // counter reset (reboot / interface re-created)
				}
				if d0, d1 := c[0]-p[0], c[1]-p[1]; d0 > 0 || d1 > 0 {
					items = append(items, agentproto.TrafficItem{Kind: agentproto.ItemIface, ID: name, Up: int64(d1), Down: int64(d0)})
				}
			}
		}
		a.ifPrev = cur
	}
	monitor := a.mon.Take()
	var ips []agentproto.IPItem
	for _, t := range a.lim.TakeIPs() {
		ips = append(ips, agentproto.IPItem{Identity: t.Identity, IP: t.IP, Up: t.Up, Down: t.Down})
	}
	if len(items) == 0 && len(monitor) == 0 && len(ips) == 0 {
		return
	}
	a.guard.Account(items)
	if _, err := a.spool.WriteBatch(items, monitor, ips, start, time.Now()); err != nil {
		slog.Error("traffic spool write failed", "err", err)
	}
	// watched live: the batch goes out now, before the next heartbeat stops
	// counting its traffic as pending
	if a.live() {
		a.flushSpool(ctx)
	}
}

// flushSpool sends pending batches; each is resent until acknowledged.
func (a *Agent) flushSpool(ctx context.Context) {
	if !a.conn.Connected() {
		return
	}
	now := time.Now()
	for _, b := range a.spool.Pending(50) {
		a.sentMu.Lock()
		if a.sent == nil {
			a.sent = map[string]sentBatch{}
		}
		last, sent := a.sent[b.BatchID]
		if sent && !last.at.IsZero() && now.Sub(last.at) < time.Minute {
			a.sentMu.Unlock()
			continue
		}
		seq := a.budgetSeq
		if sent {
			seq = last.budgetSeq
		}
		if len(a.sent) > 10000 {
			a.sent = map[string]sentBatch{}
		}
		a.sent[b.BatchID] = sentBatch{at: now, budgetSeq: seq}
		a.sentMu.Unlock()
		a.conn.Send(agentproto.TypeTraffic, b)
	}
}

func (a *Agent) shipLogs(ctx context.Context) {
	if !a.conn.Connected() {
		return
	}
	if lines := a.logs.drain(); len(lines) > 0 {
		a.conn.Send(agentproto.TypeLogBatch, agentproto.LogBatch{Source: "agent", Lines: lines})
	}
}

// UsageEvery is how often the users with limits online here are reported,
// so the panel can enforce their limits across servers.
const UsageEvery = 3 * time.Second

// shipUsage reports them (once more when the last one went offline).
func (a *Agent) shipUsage(ctx context.Context) {
	a.usageMu.Lock()
	defer a.usageMu.Unlock()
	u := a.lim.Usage()
	if len(u.Users) == 0 && !a.usageLast {
		return
	}
	if a.conn != nil && a.conn.Connected() {
		a.conn.Send(agentproto.TypeUsage, u)
	}
	a.usageLast = len(u.Users) > 0
}
