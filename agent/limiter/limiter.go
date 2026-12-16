// Package limiter enforces per-user and per-node limits on the embedded Xray
// core: speed (token buckets shared by all of a user's / node's connections
// on this server), concurrent connections, devices (distinct source IPs),
// traffic budgets counted byte by byte (a connection ends the moment the
// user's remaining traffic is used up) and an immediate kill switch for
// identities the access guard has blocked.
//
// With the panel's cluster state (SetCluster) a user's speed and device /
// connection limits are totals across servers: devices and connections on
// the other servers count here, and the speed buckets get this server's
// share of the user's total.
//
// It plugs into the admission hook of the Mahiru Xray fork
// (app/dispatcher.SetAdmitter); every proxied connection passes Admit, and
// every byte passes the returned Shaper.
package limiter

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"

	"github.com/xtls/xray-core/app/dispatcher"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"golang.org/x/time/rate"
)

// UserLimit and NodeLimit are the limits pushed by the panel (bits per
// second; zero means unlimited).
type (
	UserLimit = agentproto.UserLimit
	NodeLimit = agentproto.NodeLimit
)

// Errors returned to Xray (they end the connection).
var (
	ErrBlocked        = errors.New("access revoked")
	ErrTooManyConns   = errors.New("connection limit reached")
	ErrTooManyDevices = errors.New("device limit reached")
)

// DeviceGrace keeps a device slot reserved after its last connection closes,
// so a client reconnecting from the same IP is not raced by another device.
const DeviceGrace = 20 * time.Second

// usageIPGrace keeps recently closed devices visible to cluster usage reports
// when MaxIPs > 0, so short-lived requests finishing between Usage() ticks
// cannot bypass cross-server device limits.
const usageIPGrace = 15 * time.Second

// Synthetic identities injected into rendered Xray configs when every real user
// on an inbound is blocked; Admit always rejects them.
const (
	BlockedDummyIdentity = "u.__mahiru_blocked__"
	BlockedDummyPrefix   = "__mahiru_blocked_"
)

type rateState struct {
	bps int64
	lim *rate.Limiter
}

type bucket struct{ lim atomic.Pointer[rateState] }

// set configures the bucket for bitsPerSec (0 removes the limit).
// It swaps an immutable rateState instead of mutating Burst in place on a live
// *rate.Limiter, avoiding WaitN("exceeds limiter's burst") races.
func (b *bucket) set(bitsPerSec int64) {
	if bitsPerSec <= 0 {
		b.lim.Store(nil)
		return
	}
	if cur := b.lim.Load(); cur != nil && cur.bps == bitsPerSec {
		return
	}
	bps := float64(bitsPerSec) / 8
	burst := int(bps / 5)
	if burst < 32<<10 {
		burst = 32 << 10
	}
	b.lim.Store(&rateState{bps: bitsPerSec, lim: rate.NewLimiter(rate.Limit(bps), burst)})
}

func (b *bucket) wait(ctx context.Context, n int) error {
	for n > 0 {
		cur := b.lim.Load()
		if cur == nil {
			return nil
		}
		k := min(n, cur.lim.Burst())
		if err := cur.lim.WaitN(ctx, k); err != nil {
			return err
		}
		n -= k
	}
	return nil
}

type device struct {
	conns    int
	first    time.Time // first connection: the older devices keep their slots when the limit drops
	lastSeen time.Time
}

type userState struct {
	up, down   bucket
	conns      int
	nodeConns  map[string]int // node id -> live connections
	devices    map[string]*device
	open       map[*conn]struct{} // live connections, so a lowered limit can cut the surplus
	upN, downN atomic.Int64       // bytes since the last Usage
	// bytes since the last OnlineUsers (the panel's live speed per user)
	liveUp, liveDown atomic.Int64
	// bytes since the last AutoTick (自动限速)
	tickUp, tickDown atomic.Int64
}

// clusterEntry is one user's state on the other servers (SetCluster).
type clusterEntry struct {
	agentproto.ClusterUser
	remote  map[string]bool // RemoteIPs
	expires time.Time
}

type nodeState struct {
	up, down bucket
	conns    int
	lastSeen time.Time
}

// budget is the traffic an identity may still use on this server (bytes),
// counted live by its connections.
type budget struct {
	left        atomic.Int64
	panelBudget atomic.Int64 // last raw budget pushed by the panel (>= 0)
	unreported  atomic.Int64 // counted since the last acknowledged traffic report
	unlimited   atomic.Bool  // true once budget enforcement is lifted
	gone        bool         // no longer listed by the panel (SetBudgets only)
}

// Limiter holds the limits and the live connection state.
type Limiter struct {
	mu         sync.Mutex
	users      map[string]UserLimit
	nodes      map[string]NodeLimit
	ustate     map[string]*userState
	nstate     map[string]*nodeState
	blocked    atomic.Pointer[map[string]bool]
	budgets    atomic.Pointer[map[string]*budget]
	offline    atomic.Bool  // true when the agent has been disconnected long enough to enforce offlineCap
	offlineCap atomic.Int64 // max unacknowledged bytes per limited identity while offline (0 = none)
	budMu      sync.Mutex   // serialises SetBudgets
	rec        atomic.Pointer[Recorder]
	now        func() time.Time
	live       sync.Map // *conn -> struct{}: open connections while monitoring is on
	liveSeq    atomic.Uint64
	ips        map[string]*ipCounter             // "<identity>|<client ip>": bytes since the last report
	cluster    map[string]*clusterEntry          // user id -> the other servers (under mu)
	usageAt    time.Time                         // the previous Usage
	onlineAt   time.Time                         // the previous OnlineUsers
	seq        uint64                            // admission counter (under mu)
	auto       map[string][]agentproto.AutoLimit // user id -> 自动限速 rules
	autoSt     map[string]*autoUser              // user id -> rule state and active slowdown
	autoAt     time.Time                         // the previous AutoTick
}

// ipCounter counts the bytes of one identity from one client IP.
type ipCounter struct {
	up, down atomic.Int64
	refs     int // open connections (under Limiter.mu)
}

// IPTraffic is the traffic of one identity from one client IP.
type IPTraffic struct {
	Identity, IP string
	Up, Down     int64
}

// TakeIPs returns the bytes per identity and client IP since the last call
// and resets them.
func (l *Limiter) TakeIPs() []IPTraffic {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []IPTraffic
	for k, c := range l.ips {
		up, down := c.up.Swap(0), c.down.Swap(0)
		if up > 0 || down > 0 {
			id, ip, _ := strings.Cut(k, "|")
			out = append(out, IPTraffic{Identity: id, IP: ip, Up: up, Down: down})
		}
		if c.refs <= 0 {
			delete(l.ips, k)
		}
	}
	return out
}

// ConnRoute is an immutable, race-free snapshot of a connection's route and
// resolved/sniffed destination.
type ConnRoute struct {
	InboundTag  string
	OutboundTag string
	Host        string
	Port        int
	Network     string
	Protocol    string
	RuleTag     string
}

// Live is one open, monitored connection.
type Live struct {
	ID       uint64
	Identity string
	IP       string
	Route    ConnRoute
	Start    time.Time
	Up, Down int64
}

// Live calls fn for each open connection admitted while traffic monitoring
// was on (bytes so far).
func (l *Limiter) Live(fn func(Live)) {
	l.live.Range(func(k, _ any) bool {
		c := k.(*conn)
		fn(Live{ID: c.id, Identity: c.identity, IP: c.ip, Route: c.routeSnapshot(), Start: c.start, Up: c.up.Load(), Down: c.down.Load()})
		return true
	})
}

// Active returns a snapshot of all open monitored connections.
func (l *Limiter) Active() []Live {
	var out []Live
	l.Live(func(c Live) { out = append(out, c) })
	return out
}

// Recorder receives every finished user connection while traffic monitoring
// is on (trafficmon.Recorder).
type Recorder interface {
	RecordRoute(identity, host string, port int, network, protocol string, up, down int64)
}

// SetRecorder turns traffic monitoring on (r != nil) or off. Connections
// admitted while it is on are counted and reported when they close.
func (l *Limiter) SetRecorder(r Recorder) {
	if r == nil {
		l.rec.Store(nil)
		return
	}
	l.rec.Store(&r)
}

// New returns a limiter without limits.
func New() *Limiter {
	l := &Limiter{users: map[string]UserLimit{}, nodes: map[string]NodeLimit{}, ustate: map[string]*userState{}, ips: map[string]*ipCounter{},
		nstate: map[string]*nodeState{}, cluster: map[string]*clusterEntry{}, now: time.Now}
	empty := map[string]bool{}
	l.blocked.Store(&empty)
	return l
}

// SetLimits replaces all limits; live connections pick them up immediately.
func (l *Limiter) SetLimits(users map[string]UserLimit, nodes map[string]NodeLimit) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if users == nil {
		users = map[string]UserLimit{}
	}
	if nodes == nil {
		nodes = map[string]NodeLimit{}
	}
	l.users, l.nodes = users, nodes
	enforced := make(map[string]bool, len(l.ustate))
	for id := range l.ustate {
		l.setUserRate(id)
		l.enforce(id)
		enforced[id] = true
	}
	// Ensure base user device limits are enforced even if only uid+"/"+nid
	// entries exist in l.ustate.
	for id := range l.ustate {
		if uid := userOf(id); !enforced[uid] {
			l.enforce(uid)
			enforced[uid] = true
		}
	}
	for id, st := range l.nstate {
		n := nodes[id]
		st.up.set(n.UpBps)
		st.down.set(n.DownBps)
	}
}

// SetBlocked replaces the set of blocked identities. Their live connections
// fail on their next read / write; new ones are rejected.
func (l *Limiter) SetBlocked(identities map[string]bool) {
	cp := make(map[string]bool, len(identities))
	for k, v := range identities {
		if v {
			cp[k] = true
		}
	}
	l.blocked.Store(&cp)
}

func (l *Limiter) isBlocked(identity string) bool {
	if identity == BlockedDummyIdentity || strings.HasPrefix(identity, BlockedDummyPrefix) {
		return true
	}
	return (*l.blocked.Load())[identity]
}

// IsBlocked reports whether identity is blocked (including synthetic locked dummy identities).
func (l *Limiter) IsBlocked(identity string) bool { return l.isBlocked(identity) }

// SetBudgets installs the traffic each identity may still use (bytes; a
// negative value is unlimited, and nil disables budget enforcement), as
// computed by the panel from the traffic it has been told about. What
// connections counted after the last acknowledged report is not in the
// panel's figure yet and is taken off.
func (l *Limiter) SetBudgets(bytes map[string]int64) {
	l.budMu.Lock()
	defer l.budMu.Unlock()
	old := l.budgets.Load()
	if bytes == nil {
		if old != nil {
			for _, b := range *old {
				b.unlimited.Store(true)
			}
		}
		l.budgets.Store(nil)
		return
	}
	next := make(map[string]*budget, len(bytes))
	for id, v := range bytes {
		if v < 0 {
			if old != nil {
				if ob := (*old)[id]; ob != nil {
					ob.unlimited.Store(true)
				}
			}
			continue
		}
		b := &budget{}
		if old != nil {
			if ob := (*old)[id]; ob != nil {
				b = ob // live connections keep counting on it
			}
		}
		b.unlimited.Store(false)
		if v == 0 {
			b.panelBudget.Store(0)
			b.left.Store(0)
		} else {
			b.panelBudget.Store(v)
			b.left.Store(v - b.unreported.Load())
		}
		b.gone = false
		next[id] = b
	}
	// an identity that had a budget and is no longer listed at all (traffic
	// used up, plan ended) stays at zero until the core configuration drops
	// it; it is forgotten at the update after that
	if old != nil {
		for id, b := range *old {
			if _, listed := bytes[id]; listed || b.gone {
				continue
			}
			b.unlimited.Store(false)
			b.panelBudget.Store(0)
			b.left.Store(0)
			b.gone = true
			next[id] = b
		}
	}
	l.budgets.Store(&next)
}

// Reported tells the budgets that all traffic counted so far has been
// acknowledged by the panel (its next budgets include it).
func (l *Limiter) Reported() {
	l.budMu.Lock()
	defer l.budMu.Unlock()
	if m := l.budgets.Load(); m != nil {
		for _, b := range *m {
			b.unreported.Store(0)
		}
	}
}

// ReportedBytes credits acknowledged traffic bytes per identity so their
// unreported counters drop only by what the panel has actually received.
func (l *Limiter) ReportedBytes(bytes map[string]int64) {
	l.budMu.Lock()
	defer l.budMu.Unlock()
	m := l.budgets.Load()
	if m == nil {
		return
	}
	for id, n := range bytes {
		if n <= 0 {
			continue
		}
		b := (*m)[id]
		if b == nil {
			continue
		}
		decUnreported(b, n)
	}
}

// AckedAfterBudget credits acknowledged traffic bytes for a batch that was
// already in flight when a newer SetBudgets arrived (and subtracted those
// unreported bytes from b.left). It reduces unreported and restores up to the
// credited amount back to b.left, capped at b.panelBudget so a zero-budget or
// capped identity is never over-credited.
func (l *Limiter) AckedAfterBudget(bytes map[string]int64) {
	l.budMu.Lock()
	defer l.budMu.Unlock()
	m := l.budgets.Load()
	if m == nil {
		return
	}
	for id, n := range bytes {
		if n <= 0 {
			continue
		}
		b := (*m)[id]
		if b == nil {
			continue
		}
		credited := decUnreported(b, n)
		if credited <= 0 || b.unlimited.Load() || b.gone {
			continue
		}
		capLeft := b.panelBudget.Load()
		if capLeft <= 0 {
			continue
		}
		for {
			cur := b.left.Load()
			next := cur + credited
			if next > capLeft {
				next = capLeft
			}
			if next <= cur {
				break
			}
			if b.left.CompareAndSwap(cur, next) {
				break
			}
		}
	}
}

func decUnreported(b *budget, n int64) int64 {
	for {
		cur := b.unreported.Load()
		next := cur - n
		if next < 0 {
			next = 0
		}
		if b.unreported.CompareAndSwap(cur, next) {
			return cur - next
		}
	}
}

// SetOffline toggles whether offline budget caps apply to unacknowledged traffic.
func (l *Limiter) SetOffline(offline bool) { l.offline.Store(offline) }

// SetOfflineBudget sets the maximum unacknowledged bytes a limited identity
// may pass while offline (<= 0 disables the extra offline cap).
func (l *Limiter) SetOfflineBudget(maxBytes int64) {
	if maxBytes < 0 {
		maxBytes = 0
	}
	l.offlineCap.Store(maxBytes)
}

func (l *Limiter) budgetOf(identity string) *budget {
	if m := l.budgets.Load(); m != nil {
		return (*m)[identity]
	}
	return nil
}

func (l *Limiter) budgetExhausted(identity string) bool {
	bud := l.budgetOf(identity)
	if bud == nil || bud.unlimited.Load() {
		return false
	}
	if bud.left.Load() <= 0 {
		return true
	}
	if l.offline.Load() {
		if capBytes := l.offlineCap.Load(); capBytes > 0 && bud.unreported.Load() >= capBytes {
			return true
		}
	}
	return false
}

func (l *Limiter) spendBudget(identity string, n int32) bool {
	return l.budgetOf(identity).spend(n, l.offline.Load(), l.offlineCap.Load())
}

// spend takes n bytes from a budget; false once the remaining allowance is
// exhausted or (while offline) unacknowledged bytes exceed offlineCap.
func (b *budget) spend(n int32, offline bool, offlineCap int64) bool {
	if b == nil || b.unlimited.Load() {
		return true
	}
	unrep := b.unreported.Add(int64(n))
	left := b.left.Add(-int64(n))
	if left < 0 {
		return false
	}
	if offline && offlineCap > 0 && unrep > offlineCap {
		return false
	}
	return true
}

// ParseIdentity splits a user identity "u.<user>.<node>".
func ParseIdentity(identity string) (user, node string, ok bool) {
	rest, ok := strings.CutPrefix(identity, "u.")
	if !ok {
		return "", "", false
	}
	user, node, ok = strings.Cut(rest, ".")
	return user, node, ok && user != "" && node != ""
}

// getOrCreateUserState returns the userState for key, initializing it and its
// rate buckets if missing (under l.mu).
func (l *Limiter) getOrCreateUserState(key string) *userState {
	st := l.ustate[key]
	if st == nil {
		st = &userState{devices: map[string]*device{}, open: map[*conn]struct{}{}}
		l.ustate[key] = st
		l.setUserRate(key)
	}
	return st
}

// Admit implements the fork's dispatcher.Admitter.
func (l *Limiter) Admit(ctx context.Context, in *session.Inbound) (dispatcher.Shaper, error) {
	if in == nil || in.User == nil || in.User.Email == "" {
		return nil, nil
	}
	identity := in.User.Email
	if l.isBlocked(identity) {
		return nil, ErrBlocked
	}
	if l.budgetExhausted(identity) {
		return nil, ErrBlocked // traffic used up or offline budget reached
	}
	initRoute := initialRoute(ctx, in)
	uid, nid, ok := ParseIdentity(identity)
	if !ok {
		// internal link / probe identities: only the kill switch applies
		c := &conn{l: l, identity: identity}
		c.route.Store(initRoute)
		return c, nil
	}
	ip := ""
	if in.Source.IsValid() {
		ip = in.Source.Address.String()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// a per-node override ("<user>/<node>") has its own speed/conn quota on
	// that node, while devices (MaxIPs) are always unified on the user's base
	// state ("<user>") across all nodes and servers.
	key := uid
	if _, ok := l.users[uid+"/"+nid]; ok {
		key = uid + "/" + nid
	}
	lim := l.users[key]
	st := l.getOrCreateUserState(key)
	devState := st
	if key != uid {
		devState = l.getOrCreateUserState(uid)
	}
	now := l.now()
	// Always prune expired device slots before checking known devices or enforcing MaxIPs.
	for addr, d := range devState.devices {
		if d.conns <= 0 && now.Sub(d.lastSeen) > DeviceGrace {
			delete(devState.devices, addr)
		}
	}
	// the other servers count too (a per-node override's MaxConns is that node's
	// own, while MaxIPs is always enforced cluster-wide on the user's base state)
	ce := l.clusterOf(uid, now)
	remoteConns := 0
	if key == uid && ce != nil {
		remoteConns = ce.RemoteConns
	}
	if lim.MaxConns > 0 && st.conns+remoteConns >= lim.MaxConns {
		return nil, ErrTooManyConns
	}
	maxIPs := lim.MaxIPs
	if maxIPs <= 0 {
		maxIPs = l.users[uid].MaxIPs
	}
	if maxIPs > 0 && ip != "" {
		active := len(devState.devices)
		if ce != nil {
			for addr := range ce.remote {
				if _, here := devState.devices[addr]; !here {
					active++
				}
			}
		}
		_, here := devState.devices[ip]
		onRemote := ce != nil && ce.remote[ip]
		if !here {
			need := active + 1
			if onRemote {
				need = active
			}
			if need > maxIPs {
				return nil, ErrTooManyDevices
			}
		}
	}
	ns := l.nstate[nid]
	if ns == nil {
		ns = &nodeState{}
		nl := l.nodes[nid]
		ns.up.set(nl.UpBps)
		ns.down.set(nl.DownBps)
		l.nstate[nid] = ns
	}
	ns.conns++
	ns.lastSeen = now
	st.conns++
	if st.nodeConns == nil {
		st.nodeConns = map[string]int{}
	}
	st.nodeConns[nid]++
	if ip != "" {
		d := devState.devices[ip]
		if d == nil {
			d = &device{first: now}
			devState.devices[ip] = d
		}
		d.conns++
		d.lastSeen = now
	}
	var rec Recorder
	if r := l.rec.Load(); r != nil {
		rec = *r
	}
	// spliced traffic would bypass the buckets, the budget and the byte counts
	// (per client IP, always kept)
	in.CanSpliceCopy = 3
	var ipc *ipCounter
	if ip != "" {
		k := identity + "|" + ip
		if ipc = l.ips[k]; ipc == nil {
			ipc = &ipCounter{}
			l.ips[k] = ipc
		}
		ipc.refs++
	}
	l.seq++
	timeoutOnly := ctx != nil && session.TimeoutOnlyFromContext(ctx)
	sCtx, sCancel := context.WithCancel(context.Background())
	var stopAfter func() bool
	if ctx != nil && !timeoutOnly {
		stopAfter = context.AfterFunc(ctx, sCancel)
	}
	c := &conn{
		l:           l,
		sctx:        sCtx,
		sCancel:     sCancel,
		stopAfter:   stopAfter,
		timeoutOnly: timeoutOnly,
		identity:    identity,
		nid:         nid,
		user:        st,
		devUser:     devState,
		node:        ns,
		ip:          ip,
		ipc:         ipc,
		rec:         rec,
		seq:         l.seq,
	}
	c.route.Store(initRoute)
	st.open[c] = struct{}{}
	if rec != nil {
		c.id, c.start = l.liveSeq.Add(1), now
		l.live.Store(c, struct{}{})
	}
	return c, nil
}

func initialRoute(ctx context.Context, in *session.Inbound) *ConnRoute {
	rt := &ConnRoute{}
	if in != nil {
		rt.InboundTag = in.Tag
	}
	if ctx != nil {
		if obs := session.OutboundsFromContext(ctx); len(obs) > 0 {
			ob := obs[len(obs)-1]
			rt.OutboundTag = ob.Tag
			d := ob.OriginalTarget
			if !d.IsValid() {
				d = ob.Target
			}
			if d.IsValid() {
				rt.Host = d.Address.String()
				rt.Port = int(d.Port)
				rt.Network = d.Network.SystemString()
			}
		}
	}
	return rt
}

var _ dispatcher.RouteObserver = (*conn)(nil)

// conn is the Shaper of one connection.
type conn struct {
	l           *Limiter
	sctx        context.Context
	sCancel     context.CancelFunc
	stopAfter   func() bool
	timeoutOnly bool
	closeOnce   sync.Once
	route       atomic.Pointer[ConnRoute]
	identity    string
	nid         string
	user        *userState
	devUser     *userState
	node        *nodeState
	ip          string
	ipc         *ipCounter // bytes per client IP
	rec         Recorder   // traffic monitoring, nil when off
	up, down    atomic.Int64
	id          uint64    // live connection id (monitoring on)
	start       time.Time // admitted at (monitoring on)
	seq         uint64    // admission order
	cut         atomic.Pointer[error]
	released    bool // counted out already (cut by a lowered limit; under Limiter.mu)
}

func (c *conn) routeSnapshot() ConnRoute {
	if p := c.route.Load(); p != nil {
		return *p
	}
	return ConnRoute{}
}

// OnRoute implements dispatcher.RouteObserver, capturing Xray's resolved /
// sniffed destination and routing decision atomically before outbound dispatch.
func (c *conn) OnRoute(target xnet.Destination, protocol, outboundTag, ruleTag string) {
	next := c.routeSnapshot()
	if target.IsValid() {
		next.Host = target.Address.String()
		next.Port = int(target.Port)
		next.Network = target.Network.SystemString()
	}
	if protocol != "" {
		next.Protocol = protocol
	}
	if outboundTag != "" {
		next.OutboundTag = outboundTag
	}
	if ruleTag != "" {
		next.RuleTag = ruleTag
	}
	c.route.Store(&next)
}

// cutErr is why a lowered limit ended the connection (nil: it may run).
func (c *conn) cutErr() error {
	if e := c.cut.Load(); e != nil {
		return *e
	}
	return nil
}

func (c *conn) Uplink(n int32) error {
	if c.l.isBlocked(c.identity) || !c.l.spendBudget(c.identity, n) {
		if c.sCancel != nil {
			c.sCancel()
		}
		return ErrBlocked
	}
	if err := c.cutErr(); err != nil {
		return err
	}
	if c.user == nil {
		return nil
	}
	c.user.upN.Add(int64(n))
	c.user.liveUp.Add(int64(n))
	c.user.tickUp.Add(int64(n))
	if err := c.user.up.wait(c.sctx, int(n)); err != nil {
		if cerr := c.cutErr(); cerr != nil {
			return cerr
		}
		return err
	}
	if err := c.node.up.wait(c.sctx, int(n)); err != nil {
		if cerr := c.cutErr(); cerr != nil {
			return cerr
		}
		return err
	}
	if c.ipc != nil {
		c.ipc.up.Add(int64(n))
	}
	if c.rec != nil {
		c.up.Add(int64(n))
	}
	return nil
}

func (c *conn) Downlink(n int32) error {
	if c.l.isBlocked(c.identity) || !c.l.spendBudget(c.identity, n) {
		if c.sCancel != nil {
			c.sCancel()
		}
		return ErrBlocked
	}
	if err := c.cutErr(); err != nil {
		return err
	}
	if c.user == nil {
		return nil
	}
	c.user.downN.Add(int64(n))
	c.user.liveDown.Add(int64(n))
	c.user.tickDown.Add(int64(n))
	if err := c.user.down.wait(c.sctx, int(n)); err != nil {
		if cerr := c.cutErr(); cerr != nil {
			return cerr
		}
		return err
	}
	if err := c.node.down.wait(c.sctx, int(n)); err != nil {
		if cerr := c.cutErr(); cerr != nil {
			return cerr
		}
		return err
	}
	if c.ipc != nil {
		c.ipc.down.Add(int64(n))
	}
	if c.rec != nil {
		c.down.Add(int64(n))
	}
	return nil
}

func (c *conn) Close() {
	c.closeOnce.Do(func() {
		// On normal TCP half-close, Xray's shapedReader/shapedWriter invokes
		// Close() when one direction hits EOF while the other direction may
		// still be transferring through bucket.wait(c.sctx). Do not cancel
		// sctx on normal Close() unless the connection was cut/blocked or is
		// an XUDP TimeoutOnly flow not linked to the parent context; normal
		// connections cancel sctx automatically via AfterFunc when Xray ends
		// the full session.
		if c.cutErr() != nil || c.l.isBlocked(c.identity) || c.timeoutOnly {
			if c.stopAfter != nil {
				c.stopAfter()
			}
			if c.sCancel != nil {
				c.sCancel()
			}
		}
		if c.user == nil {
			return
		}
		if c.rec != nil {
			c.l.live.Delete(c)
			rt := c.routeSnapshot()
			c.rec.RecordRoute(c.identity, rt.Host, rt.Port, rt.Network, rt.Protocol, c.up.Load(), c.down.Load())
		}
		c.l.mu.Lock()
		defer c.l.mu.Unlock()
		if c.ipc != nil {
			c.ipc.refs--
		}
		c.release()
	})
}

// release takes the connection out of its user's counts (under Limiter.mu).
func (c *conn) release() {
	if c.released {
		return
	}
	c.released = true
	now := c.l.now()
	delete(c.user.open, c)
	c.user.conns--
	if c.user.nodeConns[c.nid]--; c.user.nodeConns[c.nid] <= 0 {
		delete(c.user.nodeConns, c.nid)
	}
	if c.node != nil {
		c.node.conns--
		c.node.lastSeen = now
	}
	devUser := c.devUser
	if devUser == nil {
		devUser = c.user
	}
	if devUser != nil {
		if d := devUser.devices[c.ip]; d != nil {
			d.conns--
			d.lastSeen = now
		}
	}
}

// enforce applies a user's connection and device limits to the connections
// already open (under mu): when a limit drops below what is in use, the
// newest connections and the newest devices are cut. A cut connection stops
// counting at once and ends on its next read or write. When fresh cluster
// state lists remote devices, surplus local devices outside the deterministic
// lexicographical keep-set are cut as well.
func (l *Limiter) enforce(key string) {
	uid := userOf(key)
	lim := l.users[key]
	maxIPs := lim.MaxIPs
	if maxIPs <= 0 {
		maxIPs = l.users[uid].MaxIPs
	}
	if maxIPs > 0 {
		if devState := l.ustate[uid]; devState != nil {
			l.enforceDevices(uid, devState, maxIPs)
		}
	}
	st := l.ustate[key]
	if st == nil || len(st.open) == 0 {
		return
	}
	if lim.MaxConns > 0 && st.conns > lim.MaxConns {
		cs := make([]*conn, 0, len(st.open))
		for c := range st.open {
			cs = append(cs, c)
		}
		sort.Slice(cs, func(i, j int) bool { return cs[i].seq < cs[j].seq })
		for _, c := range cs[lim.MaxConns:] {
			c.cutBy(ErrTooManyConns)
		}
	}
}

func (l *Limiter) enforceDevices(uid string, devState *userState, maxIPs int) {
	now := l.now()
	// Prune expired idle device slots first.
	for ip, d := range devState.devices {
		if d.conns <= 0 && now.Sub(d.lastSeen) > DeviceGrace {
			delete(devState.devices, ip)
		}
	}
	// 1. Single-server enforcement: keep oldest maxIPs active local devices
	// (by first connection time, tie-break by IP) and cut surplus connections
	// across all open states of uid (both base uid and any uid+"/"+nid).
	var ips []string
	for ip, d := range devState.devices {
		if d.conns > 0 {
			ips = append(ips, ip)
		}
	}
	if len(ips) > maxIPs {
		sort.Slice(ips, func(i, j int) bool {
			a, b := devState.devices[ips[i]], devState.devices[ips[j]]
			if !a.first.Equal(b.first) {
				return a.first.Before(b.first)
			}
			return ips[i] < ips[j]
		})
		drop := make(map[string]bool, len(ips)-maxIPs)
		for _, ip := range ips[maxIPs:] {
			drop[ip] = true
		}
		l.cutUserIPs(uid, drop, ErrTooManyDevices)
		for ip := range drop {
			delete(devState.devices, ip)
		}
		ips = ips[:maxIPs]
	}

	// 2. Cross-server enforcement: if fresh cluster state has remote IPs and
	// the union with remaining active local IPs exceeds maxIPs, sort all IPs
	// lexicographically and keep the first maxIPs deterministically across all
	// servers so they agree on the exact same keep-set.
	ce := l.clusterOf(uid, now)
	if ce != nil && len(ce.remote) > 0 {
		union := make(map[string]struct{}, len(ips)+len(ce.remote))
		for _, ip := range ips {
			union[ip] = struct{}{}
		}
		for ip := range ce.remote {
			union[ip] = struct{}{}
		}
		if len(union) > maxIPs {
			allIPs := make([]string, 0, len(union))
			for ip := range union {
				allIPs = append(allIPs, ip)
			}
			sort.Strings(allIPs)
			keep := make(map[string]bool, maxIPs)
			for _, ip := range allIPs[:maxIPs] {
				keep[ip] = true
			}
			drop := map[string]bool{}
			for _, ip := range ips {
				if !keep[ip] {
					drop[ip] = true
				}
			}
			if len(drop) > 0 {
				l.cutUserIPs(uid, drop, ErrTooManyDevices)
				for ip := range drop {
					delete(devState.devices, ip)
				}
			}
		}
	}

	// 3. Prune surplus idle grace slots (d.conns <= 0) so a closed device
	// cannot reuse a grace slot to bypass a lowered local or cluster MaxIPs.
	var idle []string
	activeCount := 0
	for ip, d := range devState.devices {
		if d.conns > 0 {
			activeCount++
		} else {
			idle = append(idle, ip)
		}
	}
	if len(idle) == 0 {
		return
	}
	if ce != nil && len(ce.remote) > 0 {
		activeUnion := make(map[string]struct{}, activeCount+len(ce.remote))
		for ip, d := range devState.devices {
			if d.conns > 0 {
				activeUnion[ip] = struct{}{}
			}
		}
		for ip := range ce.remote {
			activeUnion[ip] = struct{}{}
		}
		if activeCount > 0 && len(activeUnion) >= maxIPs {
			for _, ip := range idle {
				if _, ok := activeUnion[ip]; !ok {
					delete(devState.devices, ip)
				}
			}
		} else {
			union := make(map[string]struct{}, len(activeUnion)+len(idle))
			for ip := range activeUnion {
				union[ip] = struct{}{}
			}
			for _, ip := range idle {
				if d := devState.devices[ip]; d != nil && now.Sub(d.lastSeen) <= usageIPGrace {
					union[ip] = struct{}{}
				}
			}
			var keep map[string]bool
			if len(union) > maxIPs {
				allIPs := make([]string, 0, len(union))
				for ip := range union {
					allIPs = append(allIPs, ip)
				}
				sort.Strings(allIPs)
				keep = make(map[string]bool, maxIPs)
				for _, ip := range allIPs[:maxIPs] {
					keep[ip] = true
				}
			}
			for _, ip := range idle {
				d := devState.devices[ip]
				if d == nil {
					continue
				}
				if now.Sub(d.lastSeen) > usageIPGrace {
					if _, onRemote := ce.remote[ip]; !onRemote && len(union) >= maxIPs {
						delete(devState.devices, ip)
					}
					continue
				}
				if keep != nil && !keep[ip] {
					delete(devState.devices, ip)
				}
			}
		}
	}
	// Ensure total local device slots (active + idle) never exceed maxIPs.
	idle = idle[:0]
	for ip, d := range devState.devices {
		if d.conns <= 0 {
			idle = append(idle, ip)
		}
	}
	if activeCount+len(idle) > maxIPs {
		keepIdle := maxIPs - activeCount
		if keepIdle < 0 {
			keepIdle = 0
		}
		sort.Slice(idle, func(i, j int) bool {
			a, b := devState.devices[idle[i]], devState.devices[idle[j]]
			if !a.first.Equal(b.first) {
				return a.first.Before(b.first)
			}
			return idle[i] < idle[j]
		})
		for _, ip := range idle[keepIdle:] {
			delete(devState.devices, ip)
		}
	}
}

func (l *Limiter) cutUserIPs(uid string, drop map[string]bool, err error) {
	if len(drop) == 0 {
		return
	}
	for k, s := range l.ustate {
		if userOf(k) != uid {
			continue
		}
		for c := range s.open {
			if drop[c.ip] {
				c.cutBy(err)
			}
		}
	}
}

// cutBy ends the connection because of err (under Limiter.mu).
func (c *conn) cutBy(err error) {
	c.cut.Store(&err)
	if c.sCancel != nil {
		c.sCancel()
	}
	c.release()
}

// userOf is the user id of a state key ("<user>" or "<user>/<node>").
func userOf(key string) string {
	if i := strings.IndexByte(key, '/'); i > 0 {
		return key[:i]
	}
	return key
}

// Online returns the number of devices (source IPs) with live connections
// per user id.
func (l *Limiter) Online() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]int{}
	for key, st := range l.ustate {
		if strings.IndexByte(key, '/') >= 0 {
			continue
		}
		n := 0
		for _, d := range st.devices {
			if d.conns > 0 {
				n++
			}
		}
		if n > 0 {
			out[key] = n
		}
	}
	return out
}

// OnlineUsers returns, per user id with live connections or traffic since
// the previous call: the source IPs with live connections, the number of
// connections and the speed since the previous call (bytes per second).
func (l *Limiter) OnlineUsers() map[string]agentproto.OnlineUser {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var ms int64
	if !l.onlineAt.IsZero() {
		ms = now.Sub(l.onlineAt).Milliseconds()
	}
	l.onlineAt = now
	type acc struct {
		ips      map[string]bool
		nodes    map[string]int
		conns    int
		up, down int64
	}
	byUser := map[string]*acc{}
	for key, st := range l.ustate {
		up, down := st.liveUp.Swap(0), st.liveDown.Swap(0)
		var ips []string
		if strings.IndexByte(key, '/') < 0 {
			for addr, d := range st.devices {
				if d.conns > 0 {
					ips = append(ips, addr)
				}
			}
		}
		if st.conns == 0 && len(ips) == 0 && up == 0 && down == 0 {
			continue
		}
		a := byUser[userOf(key)]
		if a == nil {
			a = &acc{ips: map[string]bool{}, nodes: map[string]int{}}
			byUser[userOf(key)] = a
		}
		for _, ip := range ips {
			a.ips[ip] = true
		}
		a.conns += st.conns
		for nid, n := range st.nodeConns {
			a.nodes[nid] += n
		}
		a.up += up
		a.down += down
	}
	out := make(map[string]agentproto.OnlineUser, len(byUser))
	for uid, a := range byUser {
		u := agentproto.OnlineUser{Conns: a.conns}
		if len(a.nodes) > 0 {
			u.Nodes = a.nodes
		}
		if t := l.autoUntil(uid); !t.IsZero() {
			u.AutoUntil = t.Unix()
		}
		for ip := range a.ips {
			u.IPs = append(u.IPs, ip)
		}
		sort.Strings(u.IPs)
		if ms > 0 {
			u.UpBps, u.DownBps = a.up*1000/ms, a.down*1000/ms
		}
		out[uid] = u
	}
	return out
}

// Conns returns live connection counts per user id.
func (l *Limiter) Conns() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]int{}
	for key, st := range l.ustate {
		if st.conns > 0 {
			out[userOf(key)] += st.conns
		}
	}
	return out
}

// setUserRate sets a user's buckets: the limit, or this server's share of it
// while the cluster state is fresh (under mu).
func (l *Limiter) setUserRate(key string) {
	st := l.ustate[key]
	if st == nil {
		return
	}
	lim := l.users[key]
	up, down := lim.UpBps, lim.DownBps
	if ce := l.clusterOf(key, l.now()); ce != nil { // only plain user ids have one
		up, down = share(up, ce.UpBps), share(down, ce.DownBps)
	}
	if au := l.autoSt[userOf(key)]; au != nil && l.now().Before(au.until) {
		up, down = capAt(up, au.bps), capAt(down, au.bps)
	}
	st.up.set(up)
	st.down.set(down)
}

// capAt is a limit lowered to c (0 = unlimited; never raised).
func capAt(limit, c int64) int64 {
	if c <= 0 || (limit > 0 && limit <= c) {
		return limit
	}
	return c
}

// share is this server's part of a limit (0 = unlimited / no share).
func share(limit, part int64) int64 {
	if limit <= 0 || part <= 0 || part >= limit {
		return limit
	}
	return part
}

// clusterOf is the fresh cluster state of a user, nil without one (under mu).
func (l *Limiter) clusterOf(uid string, now time.Time) *clusterEntry {
	ce := l.cluster[uid]
	if ce == nil || now.After(ce.expires) {
		return nil
	}
	return ce
}

// SetCluster installs the panel's view of the other servers. Users not in
// it lose theirs; every entry ends after TTLSec unless refreshed.
func (l *Limiter) SetCluster(c agentproto.ClusterLimits) {
	ttl := time.Duration(c.TTLSec) * time.Second
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	exp := l.now().Add(ttl)
	old := l.cluster
	l.cluster = make(map[string]*clusterEntry, len(c.Users))
	for uid, u := range c.Users {
		ce := &clusterEntry{ClusterUser: u, remote: make(map[string]bool, len(u.RemoteIPs)), expires: exp}
		for _, ip := range u.RemoteIPs {
			ce.remote[ip] = true
		}
		l.cluster[uid] = ce
	}
	for uid := range old {
		if _, ok := l.cluster[uid]; !ok {
			l.setUserRate(uid)
		}
	}
	for uid := range l.cluster {
		l.setUserRate(uid)
		l.enforce(uid)
		prefix := uid + "/"
		for k := range l.ustate {
			if strings.HasPrefix(k, prefix) {
				l.enforce(k)
			}
		}
	}
}

// ExpireCluster drops cluster state the panel stopped refreshing: those
// users are back to their per-server limits. It also prunes stale devices
// and completely idle user/node state entries.
func (l *Limiter) ExpireCluster() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for uid, ce := range l.cluster {
		if now.After(ce.expires) {
			delete(l.cluster, uid)
			l.setUserRate(uid)
		}
	}
	l.sweepIdleLocked(now)
}

// sweepIdleLocked prunes expired device slots (even when MaxIPs == 0) and
// removes completely idle userState / nodeState entries (under l.mu).
func (l *Limiter) sweepIdleLocked(now time.Time) {
	for key, st := range l.ustate {
		for addr, d := range st.devices {
			if d.conns <= 0 && now.Sub(d.lastSeen) > DeviceGrace {
				delete(st.devices, addr)
			}
		}
		if st.conns <= 0 && len(st.open) == 0 && len(st.devices) == 0 &&
			st.upN.Load() == 0 && st.downN.Load() == 0 &&
			st.liveUp.Load() == 0 && st.liveDown.Load() == 0 &&
			st.tickUp.Load() == 0 && st.tickDown.Load() == 0 &&
			l.autoUntil(userOf(key)).IsZero() {
			delete(l.ustate, key)
		}
	}
	for nid, ns := range l.nstate {
		if ns.conns <= 0 && !ns.lastSeen.IsZero() && now.Sub(ns.lastSeen) > DeviceGrace {
			delete(l.nstate, nid)
		}
	}
}

// userMaxIPs returns the user's device limit: the base user limit if set,
// otherwise the strictest positive per-node override if any (under l.mu).
func (l *Limiter) userMaxIPs(uid string) int {
	if m := l.users[uid].MaxIPs; m > 0 {
		return m
	}
	best := 0
	prefix := uid + "/"
	for k, ul := range l.users {
		if strings.HasPrefix(k, prefix) && ul.MaxIPs > 0 {
			if best == 0 || ul.MaxIPs < best {
				best = ul.MaxIPs
			}
		}
	}
	return best
}

// Usage returns, for each user with a limit who is online here (or moved
// traffic since the previous call), the devices with active connections (or
// recently closed within usageIPGrace when MaxIPs > 0), connections and bytes
// since the previous call, and resets the byte counts.
func (l *Limiter) Usage() agentproto.UserUsage {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	out := agentproto.UserUsage{Users: map[string]agentproto.UserUse{}}
	if !l.usageAt.IsZero() {
		out.IntervalMs = now.Sub(l.usageAt).Milliseconds()
	}
	l.usageAt = now
	for key, st := range l.ustate {
		if strings.IndexByte(key, '/') >= 0 {
			st.upN.Store(0)
			st.downN.Store(0)
			continue
		}
		lim := l.users[key]
		if lim.MaxIPs <= 0 {
			lim.MaxIPs = l.userMaxIPs(key)
		}
		if lim.UpBps <= 0 && lim.DownBps <= 0 && lim.MaxConns <= 0 && lim.MaxIPs <= 0 {
			st.upN.Store(0)
			st.downN.Store(0)
			continue
		}
		u := agentproto.UserUse{Limit: lim, Conns: st.conns, Up: st.upN.Swap(0), Down: st.downN.Swap(0)}
		for addr, d := range st.devices {
			if d.conns > 0 || (lim.MaxIPs > 0 && now.Sub(d.lastSeen) <= usageIPGrace) {
				u.IPs = append(u.IPs, addr)
			}
		}
		if u.Conns == 0 && len(u.IPs) == 0 && u.Up == 0 && u.Down == 0 {
			continue
		}
		sort.Strings(u.IPs)
		out.Users[key] = u
	}
	return out
}
