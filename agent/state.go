package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agent/xrayrt"
	"github.com/qixishunzi/Mahiru-Agent/agentproto"
	"github.com/qixishunzi/Mahiru-Agent/forward/engine"
)

// System applies OS level networking (implemented per platform).
type System interface {
	ApplyPortHops(hops []agentproto.PortHop) error
	ApplyNftForward(rules []agentproto.ForwardRule) error
	ApplyWireGuard(ifs []agentproto.WGInterface) error
	ApplyNginx(cfg *agentproto.NginxConfig, certDir string) error
}

// Applier applies desired-state bundles with validation, snapshots and rollback.
type Applier struct {
	DataDir string
	Xray    *xrayrt.Runtime
	Fwd     *engine.Engine
	Sys     System
	Guard   *Guard
	// OnAccess is called whenever a bundle's access state becomes current.
	OnAccess func(agentproto.Access)
	// Geo fetches geo databases from the panel (nil: only local files).
	Geo GeoFetch

	actMu           sync.Mutex // serialises Apply, Restore, Reblock, StopCore, StartCore, RestartCore, SetDNSEnv, CheckDNSEnv
	accessMu        sync.Mutex // serialises ApplyAccess with Apply/Restore access updates & current.json persistence
	mu              sync.Mutex
	current         *agentproto.Bundle
	liveAccess      agentproto.Access
	hasLiveAccess   bool
	accessVersion   int64
	certSig         string // certificate versions the running core was started with
	coreID          string
	geo             geoCache
	stopped         bool              // Xray stopped from the panel (persisted in state/core-stopped)
	dnsEnv          agentproto.DNSEnv // last check of the server's resolver
	dnsFailStreak   int               // consecutive periodic non-normal DNS checks while currently normal
	suppressReblock atomic.Bool
	hasLastBlocked  bool
	lastBlocked     map[string]bool
}

// ReblockSuppressed reports whether an Apply/Restore is currently updating
// Guard access right before activating the bundle itself.
func (a *Applier) ReblockSuppressed() bool { return a.suppressReblock.Load() }

func (a *Applier) setAccessSuppressed(acc agentproto.Access) {
	a.mu.Lock()
	if a.hasLiveAccess && a.accessVersion > 0 && acc.Version < a.accessVersion {
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()
	a.suppressReblock.Store(true)
	defer a.suppressReblock.Store(false)
	a.setAccess(acc)
}

// reconcileAccessLocked compares an incoming Access against the newest live
// Access version seen so far. When isBundle is true, any bundle Access with
// Version < accessVersion is treated as stale and the live Access is preserved.
func (a *Applier) reconcileAccessLocked(acc agentproto.Access, isBundle bool) (agentproto.Access, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.hasLiveAccess && a.accessVersion > 0 {
		if isBundle {
			if acc.Version < a.accessVersion {
				return a.liveAccess, false
			}
		} else if acc.Version > 0 && acc.Version < a.accessVersion {
			return a.liveAccess, false
		}
	}
	a.liveAccess = acc
	a.hasLiveAccess = true
	if acc.Version > 0 {
		a.accessVersion = acc.Version
	}
	return acc, true
}

// ApplyAccess installs a live Access update from the panel (TypeAccess),
// enforcing monotonic Access.Version, coordinating with Apply/Restore so a
// concurrent desired-state apply cannot clobber a newer update, and persisting
// current.json atomically so agent restarts never reload stale budgets.
func (a *Applier) ApplyAccess(ctx context.Context, acc agentproto.Access) bool {
	a.accessMu.Lock()
	defer a.accessMu.Unlock()
	eff, accepted := a.reconcileAccessLocked(acc, false)
	if !accepted {
		return false
	}
	var toPersist *agentproto.Bundle
	a.mu.Lock()
	if a.current != nil {
		cp := *a.current
		cp.Access = eff
		a.current = &cp
		toPersist = &cp
	}
	a.mu.Unlock()
	if toPersist != nil {
		a.persist(toPersist)
	}
	a.setAccess(eff)
	return true
}

func copySet(m map[string]bool) map[string]bool {
	cp := make(map[string]bool, len(m))
	for k, v := range m {
		if v {
			cp[k] = true
		}
	}
	return cp
}

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func (a *Applier) needsReblockLocked(curBlocked map[string]bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.hasLastBlocked {
		return true
	}
	return !sameSet(curBlocked, a.lastBlocked)
}

func (a *Applier) stoppedFile() string { return filepath.Join(a.stateDir(), "core-stopped") }

// CoreStopped reports whether Xray was stopped from the panel.
func (a *Applier) CoreStopped() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stopped
}

// StopCore stops Xray and keeps it stopped (new configurations are still
// taken, but not run) until StartCore.
func (a *Applier) StopCore() error {
	a.actMu.Lock()
	defer a.actMu.Unlock()
	a.mu.Lock()
	a.stopped = true
	a.mu.Unlock()
	if err := os.MkdirAll(a.stateDir(), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(a.stoppedFile(), []byte("1\n"), 0o600); err != nil {
		return err
	}
	a.Xray.Stop()
	return nil
}

// StartCore clears a stop and (re)starts Xray with the current configuration.
func (a *Applier) StartCore(ctx context.Context) error {
	a.actMu.Lock()
	defer a.actMu.Unlock()
	a.mu.Lock()
	a.stopped = false
	a.mu.Unlock()
	if err := os.Remove(a.stoppedFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return a.restartCoreLocked(ctx)
}

// DNSStatus is the last checked state of the server's resolver ("" before the first check).
func (a *Applier) DNSStatus() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.dnsEnv.Status
}

// DNSEnv is the last check of the server's resolver.
func (a *Applier) DNSEnv() agentproto.DNSEnv {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.dnsEnv
}

// SetDNSEnv records a check and, when the state changed and the running
// configuration is in DNS auto mode, renders and applies it again.
func (a *Applier) SetDNSEnv(ctx context.Context, env agentproto.DNSEnv) {
	a.actMu.Lock()
	defer a.actMu.Unlock()
	a.applyDNSEnvLocked(ctx, env, false)
}

// CheckDNSEnv records a periodic DNS check. Downgrading from DNSNormal to a
// non-normal status requires 2 consecutive failed checks so a transient resolver
// hiccup does not trigger a full Xray restart.
func (a *Applier) CheckDNSEnv(ctx context.Context, env agentproto.DNSEnv) {
	a.actMu.Lock()
	defer a.actMu.Unlock()
	a.applyDNSEnvLocked(ctx, env, true)
}

func (a *Applier) applyDNSEnvLocked(ctx context.Context, env agentproto.DNSEnv, periodic bool) {
	a.mu.Lock()
	if periodic && a.dnsEnv.Status == agentproto.DNSNormal && env.Status != agentproto.DNSNormal {
		a.dnsFailStreak++
		streak := a.dnsFailStreak
		if streak < 2 {
			a.mu.Unlock()
			slog.Warn("transient server DNS check failed; waiting for confirmation", "status", env.Status, "streak", streak)
			return
		}
	}
	a.dnsFailStreak = 0
	changed := env.Status != a.dnsEnv.Status
	a.dnsEnv = env
	cur := a.current
	a.mu.Unlock()
	if !changed || cur == nil || len(cur.Cores) == 0 || !cur.Cores[0].DNSAuto {
		return
	}
	slog.Info("server DNS changed; applying the configuration again", "dns", env.Status)
	if err := a.activate(ctx, cur, nil); err != nil {
		slog.Error("re-applying configuration after DNS change failed", "err", err)
	}
}

// NewApplier creates an applier.
func NewApplier(dataDir string, xr *xrayrt.Runtime, fwd *engine.Engine, sys System, guard *Guard) *Applier {
	useGeoDir(dataDir)
	a := &Applier{DataDir: dataDir, Xray: xr, Fwd: fwd, Sys: sys, Guard: guard}
	_, err := os.Stat(a.stoppedFile())
	a.stopped = err == nil
	return a
}

func (a *Applier) setAccess(acc agentproto.Access) {
	if a.Guard != nil {
		a.Guard.SetAccess(acc)
	}
	if a.OnAccess != nil {
		a.OnAccess(acc)
	}
}

func (a *Applier) stateDir() string { return filepath.Join(a.DataDir, "state") }
func (a *Applier) certDir() string  { return filepath.Join(a.DataDir, "certs") }

// Current returns the applied bundle.
func (a *Applier) Current() *agentproto.Bundle {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.current
}

// Applied returns the applied revision and digest.
func (a *Applier) Applied() (int64, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current == nil {
		return 0, ""
	}
	return a.current.Revision, a.current.Digest
}

// Restore loads the last applied bundle from disk and starts it. Used at
// startup so services run even when the panel is unreachable.
func (a *Applier) Restore(ctx context.Context) error {
	a.actMu.Lock()
	defer a.actMu.Unlock()
	raw, err := os.ReadFile(filepath.Join(a.stateDir(), "current.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var b agentproto.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return err
	}
	a.accessMu.Lock()
	effAcc, accepted := a.reconcileAccessLocked(b.Access, true)
	b.Access = effAcc
	a.mu.Lock()
	a.current = &b
	a.mu.Unlock()
	if accepted {
		a.setAccessSuppressed(effAcc)
	}
	a.accessMu.Unlock()
	if err := a.activate(ctx, &b, nil); err != nil {
		a.accessMu.Lock()
		a.mu.Lock()
		a.current = nil
		a.mu.Unlock()
		a.accessMu.Unlock()
		return fmt.Errorf("restore revision %d: %w", b.Revision, err)
	}
	slog.Info("restored last applied configuration", "revision", b.Revision)
	return nil
}

// Apply runs the full pipeline and returns the state report.
func (a *Applier) Apply(ctx context.Context, b *agentproto.Bundle) agentproto.StateReport {
	rep := agentproto.StateReport{Revision: b.Revision, Digest: b.Digest}
	if d := b.ComputeDigest(); d != b.Digest {
		rep.Status, rep.Stage, rep.Error = agentproto.StatusFailed, "verify_digest", "bundle digest mismatch"
		return rep
	}
	a.actMu.Lock()
	defer a.actMu.Unlock()
	a.mu.Lock()
	prev := a.current
	a.mu.Unlock()
	if prev != nil && prev.Digest == b.Digest {
		// same configuration under a new revision number
		a.accessMu.Lock()
		effAcc, accepted := a.reconcileAccessLocked(b.Access, true)
		a.mu.Lock()
		cp := *a.current
		cp.Revision = b.Revision
		cp.Access = effAcc
		a.current = &cp
		a.mu.Unlock()
		a.persist(&cp)
		if accepted {
			a.setAccessSuppressed(effAcc)
		}
		a.accessMu.Unlock()
		if a.Guard != nil && a.needsReblockLocked(a.Guard.Blocked()) {
			if err := a.activate(ctx, &cp, nil); err != nil {
				slog.Error("re-applying access restrictions failed", "err", err)
			}
		}
		rep.Status = agentproto.StatusApplied
		return rep
	}
	// 1. stage + static validation
	stage := filepath.Join(a.stateDir(), "staging", strconv.FormatInt(b.Revision, 10))
	os.RemoveAll(stage)
	defer os.RemoveAll(stage)
	if err := a.stageAndValidate(ctx, b, stage); err != nil {
		rep.Status, rep.Stage, rep.Error = agentproto.StatusFailed, "validate", err.Error()
		return rep
	}
	// 2. port availability
	if err := a.checkPorts(b, prev); err != nil {
		rep.Status, rep.Stage, rep.Error = agentproto.StatusFailed, "port_check", err.Error()
		return rep
	}
	// 3. snapshot
	if prev != nil {
		a.snapshot(prev)
	}
	// 4. apply + 5. verify
	a.accessMu.Lock()
	effAcc, accepted := a.reconcileAccessLocked(b.Access, true)
	next := *b
	next.Access = effAcc
	if accepted {
		a.setAccessSuppressed(effAcc)
	}
	a.accessMu.Unlock()
	if err := a.activate(ctx, &next, prev); err != nil {
		slog.Error("apply failed; rolling back", "revision", b.Revision, "err", err)
		rep.Status, rep.Stage, rep.Error = agentproto.StatusRolledBack, "apply", err.Error()
		if prev != nil {
			a.accessMu.Lock()
			rb := *prev
			a.mu.Lock()
			if a.hasLiveAccess && a.accessVersion > 0 && rb.Access.Version < a.accessVersion {
				rb.Access = a.liveAccess
				a.current = &rb
				a.mu.Unlock()
			} else {
				a.liveAccess = rb.Access
				a.hasLiveAccess = true
				if rb.Access.Version > 0 {
					a.accessVersion = rb.Access.Version
				}
				a.current = &rb
				a.mu.Unlock()
				a.setAccessSuppressed(rb.Access)
			}
			a.accessMu.Unlock()
			if rerr := a.activate(ctx, &rb, &next); rerr != nil {
				rep.Status = agentproto.StatusFailed
				rep.Error += "; rollback failed: " + rerr.Error()
			}
		} else {
			a.Xray.Stop()
			a.Fwd.Apply(nil)
			rep.Status = agentproto.StatusFailed
		}
		return rep
	}
	a.accessMu.Lock()
	a.mu.Lock()
	if a.hasLiveAccess {
		next.Access = a.liveAccess
	}
	a.current = &next
	a.mu.Unlock()
	a.persist(&next)
	a.accessMu.Unlock()
	rep.Status = agentproto.StatusApplied
	return rep
}

func (a *Applier) stageAndValidate(ctx context.Context, b *agentproto.Bundle, stage string) error {
	if err := os.MkdirAll(filepath.Join(stage, "certs"), 0o700); err != nil {
		return err
	}
	certStage := filepath.Join(stage, "certs")
	if err := writeCerts(certStage, b.Certificates); err != nil {
		return err
	}
	blocked := map[string]bool{}
	if a.Guard != nil {
		blocked = a.Guard.Blocked()
	}
	if len(b.Cores) > 1 {
		return errors.New("only one Xray instance per server is supported")
	}
	for _, cc := range b.Cores {
		if cc.Kind != "" && cc.Kind != "xray" {
			return fmt.Errorf("core kind %q is not supported (Xray is built into the agent)", cc.Kind)
		}
		cfg, err := RenderCore(cc, certStage, a.DataDir, blocked, a.DNSStatus())
		if err != nil {
			return fmt.Errorf("core %s: %w", cc.InstanceID, err)
		}
		if err := a.ensureGeo(ctx, cfg); err != nil {
			return err
		}
		if err := xrayrt.Validate(cfg); err != nil {
			return err
		}
	}
	if err := engine.Validate(b.Forward); err != nil {
		return err
	}
	var nft []agentproto.ForwardRule
	for _, r := range b.Forward {
		if r.Engine == "nftables" {
			nft = append(nft, r)
		}
	}
	if _, err := buildNftForwardScript(nft); err != nil {
		return err
	}
	if err := validatePortHops(b.PortHops); err != nil {
		return err
	}
	if _, err := planWireGuardInterfaces(b.WireGuard); err != nil {
		return err
	}
	return nil
}

func listenSet(b *agentproto.Bundle) map[string]bool {
	out := map[string]bool{}
	if b == nil {
		return out
	}
	for _, cc := range b.Cores {
		for _, p := range cc.Listen {
			out[p.Network+"/"+strconv.Itoa(p.Port)] = true
		}
	}
	for _, r := range b.Forward {
		_, ps, err := net.SplitHostPort(r.Listen)
		if err != nil {
			continue
		}
		port, _ := strconv.Atoi(ps)
		n := r.PortCount
		if n <= 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			for _, proto := range []string{"tcp", "udp"} {
				if r.Protocol == proto || r.Protocol == "both" || (r.Protocol == "" && proto == "tcp") {
					out[proto+"/"+strconv.Itoa(port+i)] = true
				}
			}
		}
	}
	return out
}

// checkPorts verifies that ports new in this revision are free.
func (a *Applier) checkPorts(b, prev *agentproto.Bundle) error {
	old := listenSet(prev)
	var busy []string
	for k := range listenSet(b) {
		if old[k] {
			continue // owned by us already
		}
		proto, ps, _ := cutSlash(k)
		port, _ := strconv.Atoi(ps)
		if proto == "tcp" {
			ln, err := net.Listen("tcp", ":"+ps)
			if err != nil {
				busy = append(busy, k)
				continue
			}
			ln.Close()
		} else {
			pc, err := net.ListenPacket("udp", ":"+ps)
			if err != nil {
				busy = append(busy, k)
				continue
			}
			pc.Close()
		}
		_ = port
	}
	if len(busy) > 0 {
		sort.Strings(busy)
		return fmt.Errorf("ports already in use by other processes: %v", busy)
	}
	return nil
}

func cutSlash(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

// activate writes live files and (re)starts what changed, then verifies.
func (a *Applier) activate(ctx context.Context, b, other *agentproto.Bundle) error {
	if err := writeCerts(a.certDir(), b.Certificates); err != nil {
		return err
	}
	blocked := map[string]bool{}
	if a.Guard != nil {
		blocked = a.Guard.Blocked()
	}
	var restarted []agentproto.CoreConfig
	a.mu.Lock()
	stopped := a.stopped
	a.mu.Unlock()
	if len(b.Cores) == 0 || stopped {
		a.Xray.Stop()
		a.mu.Lock()
		a.certSig = ""
		if len(b.Cores) == 0 {
			a.coreID = ""
		} else {
			a.coreID = b.Cores[0].InstanceID // stopped: still this configuration's instance
		}
		a.mu.Unlock()
	} else {
		cc := b.Cores[0]
		cfg, err := RenderCore(cc, a.certDir(), a.DataDir, blocked, a.DNSStatus())
		if err != nil {
			return err
		}
		sig := certVersions(b.Certificates)
		a.mu.Lock()
		force := sig != a.certSig // renewed certificates keep their paths
		a.mu.Unlock()
		hot, err := a.Xray.Apply(cfg, force)
		if err != nil {
			return fmt.Errorf("start xray: %w", err)
		}
		a.mu.Lock()
		a.certSig, a.coreID = sig, cc.InstanceID
		a.mu.Unlock()
		if !hot {
			restarted = append(restarted, cc)
		}
	}
	if err := a.Fwd.Apply(b.Forward); err != nil {
		return fmt.Errorf("forward: %w", err)
	}
	if a.Sys != nil {
		var nft []agentproto.ForwardRule
		for _, r := range b.Forward {
			if r.Engine == "nftables" {
				nft = append(nft, r)
			}
		}
		if err := a.Sys.ApplyNftForward(nft); err != nil {
			return fmt.Errorf("nftables forward: %w", err)
		}
		if err := a.Sys.ApplyPortHops(b.PortHops); err != nil {
			return fmt.Errorf("port hopping: %w", err)
		}
		if err := a.Sys.ApplyWireGuard(b.WireGuard); err != nil {
			return fmt.Errorf("wireguard: %w", err)
		}
		if err := a.Sys.ApplyNginx(b.Nginx, a.certDir()); err != nil {
			return fmt.Errorf("nginx: %w", err)
		}
	}
	if err := a.verify(ctx, restarted); err != nil {
		return err
	}
	a.mu.Lock()
	a.lastBlocked = copySet(blocked)
	a.hasLastBlocked = true
	a.mu.Unlock()
	return nil
}

func certVersions(cs []agentproto.Certificate) string {
	s := ""
	for _, c := range cs {
		s += c.ID + ":" + strconv.Itoa(c.Version) + ","
	}
	return s
}

// verify checks that a (re)started core accepts on its ports.
func (a *Applier) verify(ctx context.Context, cores []agentproto.CoreConfig) error {
	for _, cc := range cores {
		if st := a.Xray.Status(); !st.Running {
			return fmt.Errorf("xray is not running: %s", st.Error)
		}
		for _, p := range cc.Listen {
			if p.Network == "tcp" {
				c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(p.Port), 2*time.Second)
				if err != nil {
					c, err = net.DialTimeout("tcp", "[::1]:"+strconv.Itoa(p.Port), 2*time.Second)
				}
				if err != nil {
					return fmt.Errorf("xray is not listening on tcp/%d", p.Port)
				}
				c.Close()
			} else if !UDPPortOpen(p.Port) {
				return fmt.Errorf("xray is not listening on udp/%d", p.Port)
			}
		}
	}
	return nil
}

// RestartCore restarts the embedded core with the current configuration.
func (a *Applier) RestartCore(ctx context.Context) error {
	a.actMu.Lock()
	defer a.actMu.Unlock()
	return a.restartCoreLocked(ctx)
}

func (a *Applier) restartCoreLocked(ctx context.Context) error {
	a.mu.Lock()
	a.certSig = "-" // differs from any real signature: forces a restart
	cur := a.current
	a.mu.Unlock()
	if cur == nil {
		return errors.New("no configuration applied yet")
	}
	return a.activate(ctx, cur, nil)
}

// CoreInstanceID is the panel's id of the running core instance.
func (a *Applier) CoreInstanceID() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.coreID
}

// Reblock re-renders cores after the guard's blocked set changed.
func (a *Applier) Reblock(ctx context.Context) {
	if a.ReblockSuppressed() {
		return
	}
	a.actMu.Lock()
	defer a.actMu.Unlock()
	a.mu.Lock()
	cur := a.current
	a.mu.Unlock()
	if cur == nil {
		return
	}
	if a.Guard != nil && !a.needsReblockLocked(a.Guard.Blocked()) {
		return
	}
	if err := a.activate(ctx, cur, nil); err != nil {
		slog.Error("re-applying access restrictions failed", "err", err)
	}
}

func (a *Applier) persist(b *agentproto.Bundle) {
	os.MkdirAll(a.stateDir(), 0o700)
	raw, err := json.Marshal(b)
	if err != nil {
		return
	}
	if err := writeSync(filepath.Join(a.stateDir(), "current.json"), raw); err != nil {
		slog.Error("persist state failed", "err", err)
	}
}

func (a *Applier) snapshot(b *agentproto.Bundle) {
	dir := filepath.Join(a.stateDir(), "snapshots")
	os.MkdirAll(dir, 0o700)
	raw, err := json.Marshal(b)
	if err == nil {
		writeSync(filepath.Join(dir, fmt.Sprintf("%010d.json", b.Revision)), raw)
	}
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for len(names) > 5 {
		os.Remove(filepath.Join(dir, names[0]))
		names = names[1:]
	}
}

func writeCerts(dir string, certs []agentproto.Certificate) error {
	for _, c := range certs {
		d := filepath.Join(dir, c.ID)
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(d, "fullchain.pem"), []byte(c.CertPEM), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(d, "privkey.pem"), []byte(c.KeyPEM), 0o600); err != nil {
			return err
		}
	}
	return nil
}
