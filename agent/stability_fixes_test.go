package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"

	"github.com/qixishunzi/Mahiru-Agent/agent/limiter"
	"github.com/qixishunzi/Mahiru-Agent/agent/trafficmon"
	"github.com/qixishunzi/Mahiru-Agent/agent/xrayrt"
	"github.com/qixishunzi/Mahiru-Agent/agentproto"
	"github.com/qixishunzi/Mahiru-Agent/forward/engine"
)

// Bug #1: Monotonic Access.Version in Guard & Applier, ApplyAccess persistence
// to current.json, and protection against stale ConfigRevision bundles clobbering
// newer live Access updates on both fast and full Apply paths.
func TestMonotonicAccessVersionPersistAndNoClobber(t *testing.T) {
	dir := t.TempDir()
	xr := xrayrt.New()
	defer xr.Stop()
	fwd := engine.New()
	defer fwd.Close()
	g := NewGuard()
	lim := limiter.New()
	ap := NewApplier(dir, xr, fwd, &countSystem{}, g)
	ap.OnAccess = func(acc agentproto.Access) {
		budgets := map[string]int64{}
		for _, id := range acc.Identities {
			budgets[id.Identity] = id.BudgetBytes
		}
		lim.SetBudgets(budgets)
	}

	mkBundle := func(rev, accVer, budget int64, level string) *agentproto.Bundle {
		b := &agentproto.Bundle{
			Revision: rev,
			Cores: []agentproto.CoreConfig{{
				InstanceID: "ci1",
				Kind:       "xray",
				Config:     json.RawMessage(`{"log":{"loglevel":"` + level + `"},"outbounds":[{"protocol":"freedom","tag":"direct"}]}`),
			}},
			Access: agentproto.Access{
				Version:    accVer,
				Policy:     agentproto.AccessPolicy{Enforce: true},
				Identities: []agentproto.Identity{{Identity: "u.u1.n1", BudgetBytes: budget}},
			},
		}
		b.Digest = b.ComputeDigest()
		return b
	}

	ctx := context.Background()
	// 1. Apply rev 1 with Access v10 (budget 1 GiB)
	if rep := ap.Apply(ctx, mkBundle(1, 10, 1<<30, "warning")); rep.Status != agentproto.StatusApplied {
		t.Fatalf("apply rev 1 failed: %+v", rep)
	}

	// 2. Live TypeAccess v20 updates budget to 50 GiB and persists current.json
	v20 := agentproto.Access{
		Version:    20,
		Policy:     agentproto.AccessPolicy{Enforce: true},
		Identities: []agentproto.Identity{{Identity: "u.u1.n1", BudgetBytes: 50 << 30}},
	}
	if !ap.ApplyAccess(ctx, v20) {
		t.Fatal("ApplyAccess v20 should be accepted")
	}
	if got := ap.Current().Access; got.Version != 20 || got.Identities[0].BudgetBytes != 50<<30 {
		t.Fatalf("current access after v20 = %+v", got)
	}

	// 3. Stale TypeAccess v15 must be ignored by both Applier and Guard
	v15 := agentproto.Access{
		Version:    15,
		Policy:     agentproto.AccessPolicy{Enforce: true},
		Identities: []agentproto.Identity{{Identity: "u.u1.n1", BudgetBytes: 100}},
	}
	if ap.ApplyAccess(ctx, v15) {
		t.Fatal("stale ApplyAccess v15 must be ignored")
	}
	g.SetAccess(v15)
	if got := g.Access(); got.Version != 20 || got.Identities[0].BudgetBytes != 50<<30 {
		t.Fatalf("Guard allowed stale Access v15: %+v", got)
	}

	// 4. Stale bundle on fast path (same Digest, rev 2, Access v12) must NOT clobber v20
	if rep := ap.Apply(ctx, mkBundle(2, 12, 1<<30, "warning")); rep.Status != agentproto.StatusApplied {
		t.Fatalf("fast path apply rev 2 failed: %+v", rep)
	}
	if got := ap.Current().Access; got.Version != 20 || got.Identities[0].BudgetBytes != 50<<30 {
		t.Fatalf("fast path Apply clobbered v20 with stale v12: %+v", got)
	}
	if got := g.Access(); got.Version != 20 || got.Identities[0].BudgetBytes != 50<<30 {
		t.Fatalf("Guard clobbered on fast path Apply: %+v", got)
	}

	// 5. Stale bundle on full path (different Digest, rev 3, Access v14) must NOT clobber v20
	if rep := ap.Apply(ctx, mkBundle(3, 14, 1<<30, "error")); rep.Status != agentproto.StatusApplied {
		t.Fatalf("full path apply rev 3 failed: %+v", rep)
	}
	if got := ap.Current().Access; got.Version != 20 || got.Identities[0].BudgetBytes != 50<<30 {
		t.Fatalf("full path Apply clobbered v20 with stale v14: %+v", got)
	}

	// 6. Restart agent (fresh Applier + Restore) must reload persisted v20 (50 GiB), NOT stale 1 GiB!
	xr2 := xrayrt.New()
	defer xr2.Stop()
	fwd2 := engine.New()
	defer fwd2.Close()
	g2 := NewGuard()
	ap2 := NewApplier(dir, xr2, fwd2, &countSystem{}, g2)
	if err := ap2.Restore(ctx); err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	if got := ap2.Current().Access; got.Version != 20 || got.Identities[0].BudgetBytes != 50<<30 {
		t.Fatalf("Restore loaded stale Access from current.json: %+v", got)
	}
	if got := g2.Access(); got.Version != 20 || got.Identities[0].BudgetBytes != 50<<30 {
		t.Fatalf("Restored Guard has stale Access: %+v", got)
	}

	// 7. Concurrent Apply + ApplyAccess stress: highest version always wins without races
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := int64(0); i < 5; i++ {
			lvl := "warning"
			if i%2 == 1 {
				lvl = "error"
			}
			_ = ap.Apply(ctx, mkBundle(10+i, 15, 1<<30, lvl))
		}
	}()
	go func() {
		defer wg.Done()
		for v := int64(21); v <= 30; v++ {
			ap.ApplyAccess(ctx, agentproto.Access{
				Version:    v,
				Policy:     agentproto.AccessPolicy{Enforce: true},
				Identities: []agentproto.Identity{{Identity: "u.u1.n1", BudgetBytes: v << 30}},
			})
		}
	}()
	wg.Wait()
	if got := ap.Current().Access; got.Version != 30 || got.Identities[0].BudgetBytes != 30<<30 {
		t.Fatalf("after concurrent Apply/ApplyAccess: got version=%d budget=%d, want 30", got.Version, got.Identities[0].BudgetBytes)
	}
}

// Bug #2: Blocking a user referenced in routing.rules[*].user must NOT change
// the Xray skeleton hash or force a full Xray restart; and dummySSUser must be
// deterministic across repeated renders.
func TestReblockHotSyncWithRoutingRulesAndDeterministicDummySS(t *testing.T) {
	// Find an ephemeral port for Xray VLESS inbound
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	rawCfg := map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag":      "vless-in",
				"protocol": "vless",
				"listen":   "127.0.0.1",
				"port":     port,
				"settings": map[string]any{
					"decryption": "none",
					"clients": []any{
						map[string]any{"id": "11111111-1111-1111-1111-111111111111", "email": "u.u1.n1"},
						map[string]any{"id": "22222222-2222-2222-2222-222222222222", "email": "u.u2.n1"},
					},
				},
			},
		},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{"type": "field", "user": []any{"u.u1.n1"}, "outboundTag": "direct"},
				map[string]any{"type": "field", "user": []any{"u.u1.n1", "u.u2.n1"}, "outboundTag": "direct"},
			},
		},
		"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
	}
	cfgBytes, _ := json.Marshal(rawCfg)
	cc := agentproto.CoreConfig{InstanceID: "c1", Kind: "xray", Config: cfgBytes}

	dir := t.TempDir()
	xr := xrayrt.New()
	defer xr.Stop()

	cfg1, err := RenderCore(cc, dir, dir, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xr.Apply(cfg1, false); err != nil {
		t.Fatalf("initial xray apply failed: %v", err)
	}
	if st := xr.Status(); st.Restarts != 1 {
		t.Fatalf("initial restarts = %d, want 1", st.Restarts)
	}

	// Block u.u1.n1 -> MUST hot-sync without restarting Xray!
	cfg2, err := RenderCore(cc, dir, dir, map[string]bool{"u.u1.n1": true}, "")
	if err != nil {
		t.Fatal(err)
	}
	hot, err := xr.Apply(cfg2, false)
	if err != nil {
		t.Fatalf("blocked xray apply failed: %v", err)
	}
	if !hot || xr.Status().Restarts != 1 {
		t.Fatalf("blocking user triggered full Xray restart! hot=%v restarts=%d", hot, xr.Status().Restarts)
	}

	// Deterministic dummySSUser + dummyAccount across repeated renders
	psk16 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	ssCfg, _ := json.Marshal(map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag": "ss-in", "protocol": "shadowsocks", "port": 9001, "listen": "127.0.0.1",
				"settings": map[string]any{
					"method": "2022-blake3-aes-128-gcm", "password": psk16, "network": "tcp,udp",
					"clients": []any{map[string]any{"email": "u.u1.n1", "password": psk16}},
				},
			},
			map[string]any{
				"tag": "http-in", "protocol": "http", "port": 9002, "listen": "127.0.0.1",
				"settings": map[string]any{
					"accounts": []any{map[string]any{"user": "u.u1.n1", "pass": "pw"}},
				},
			},
		},
		"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
	})
	ssCC := agentproto.CoreConfig{Config: ssCfg}
	r1, err := RenderCore(ssCC, dir, dir, map[string]bool{"u.u1.n1": true}, "")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := RenderCore(ssCC, dir, dir, map[string]bool{"u.u1.n1": true}, "")
	if err != nil {
		t.Fatal(err)
	}
	if string(r1) != string(r2) {
		t.Fatalf("blocked dummy render is non-deterministic:\n%s\nvs\n%s", r1, r2)
	}
}

// Bug #3a: Traffic batch in-flight vs TypeAccess arrival orderings never double-deduct
// traffic budgets (nor unblock an explicit 0-budget user).
func TestAgentBudgetAckBeforeAndAfterAccess(t *testing.T) {
	newTestAgent := func(t *testing.T) *Agent {
		t.Helper()
		dir := t.TempDir()
		sp, err := OpenSpool(filepath.Join(dir, "spool"), "srv1", "boot1")
		if err != nil {
			t.Fatal(err)
		}
		c := testConn(t, "http://127.0.0.1:18080")
		c.connected.Store(true)
		a := &Agent{
			cfg:   &Config{DataDir: dir},
			conn:  c,
			xr:    xrayrt.New(),
			lim:   limiter.New(),
			mon:   trafficmon.New(0),
			fwd:   engine.New(),
			guard: NewGuard(),
			spool: sp,
			sent:  map[string]sentBatch{},
		}
		a.applier = NewApplier(dir, a.xr, a.fwd, nil, a.guard)
		a.applier.OnAccess = a.applyLimits
		t.Cleanup(func() {
			a.fwd.Close()
			a.xr.Stop()
		})
		return a
	}

	spend := func(t *testing.T, lim *limiter.Limiter, id string, n int32) {
		t.Helper()
		in := &session.Inbound{
			User:   &protocol.MemoryUser{Email: id},
			Source: xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 40000),
		}
		sh, err := lim.Admit(context.Background(), in)
		if err != nil {
			t.Fatalf("Admit(%s): %v", id, err)
		}
		defer sh.Close()
		if err := sh.Downlink(n); err != nil {
			t.Fatalf("Downlink(%d): %v", n, err)
		}
	}

	id := "u.u1.n1"
	now := time.Now()

	// Ordering A: TypeAck(B1) arrives BEFORE TypeAccess(600)
	t.Run("AckBeforeAccess", func(t *testing.T) {
		a := newTestAgent(t)
		a.applier.ApplyAccess(context.Background(), agentproto.Access{
			Version:    1,
			Policy:     agentproto.AccessPolicy{Enforce: true},
			Identities: []agentproto.Identity{{Identity: id, BudgetBytes: 1000}},
		})
		spend(t, a.lim, id, 400)
		b1, err := a.spool.Write([]agentproto.TrafficItem{{Kind: agentproto.ItemIdentity, ID: id, Down: 400}}, now, now)
		if err != nil {
			t.Fatal(err)
		}
		a.flushSpool(context.Background())
		spend(t, a.lim, id, 100) // 100 more not in B1

		a.ackBatch(b1.BatchID)
		a.applier.ApplyAccess(context.Background(), agentproto.Access{
			Version:    2,
			Policy:     agentproto.AccessPolicy{Enforce: true},
			Identities: []agentproto.Identity{{Identity: id, BudgetBytes: 600}},
		})
		// Exactly 500 bytes must remain: spending 500 succeeds, next 1 byte blocks!
		spend(t, a.lim, id, 500)
		in := &session.Inbound{
			User:   &protocol.MemoryUser{Email: id},
			Source: xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 40001),
		}
		if _, err := a.lim.Admit(context.Background(), in); !errors.Is(err, limiter.ErrBlocked) {
			t.Fatalf("expected ErrBlocked after spending exact remaining 500, got %v", err)
		}
	})

	// Ordering B: TypeAccess(600) arrives BEFORE TypeAck(B1) (the double-deduction race!)
	t.Run("AccessBeforeAck", func(t *testing.T) {
		a := newTestAgent(t)
		a.applier.ApplyAccess(context.Background(), agentproto.Access{
			Version:    1,
			Policy:     agentproto.AccessPolicy{Enforce: true},
			Identities: []agentproto.Identity{{Identity: id, BudgetBytes: 1000}},
		})
		spend(t, a.lim, id, 400)
		b1, err := a.spool.Write([]agentproto.TrafficItem{{Kind: agentproto.ItemIdentity, ID: id, Down: 400}}, now, now)
		if err != nil {
			t.Fatal(err)
		}
		a.flushSpool(context.Background())
		spend(t, a.lim, id, 100) // unreported = 500

		// TypeAccess(600) arrives BEFORE TypeAck(B1) -> temporarily left = 600 - 500 = 100
		a.applier.ApplyAccess(context.Background(), agentproto.Access{
			Version:    2,
			Policy:     agentproto.AccessPolicy{Enforce: true},
			Identities: []agentproto.Identity{{Identity: id, BudgetBytes: 600}},
		})
		// TypeAck(B1) arrives right after -> MUST credit 400 back so left == 500!
		a.ackBatch(b1.BatchID)

		// Spending 450 bytes must succeed (would have failed at 100 without fix!)
		spend(t, a.lim, id, 450)
		// Spending 50 more exhausts remaining 500
		spend(t, a.lim, id, 50)
		in := &session.Inbound{
			User:   &protocol.MemoryUser{Email: id},
			Source: xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 40001),
		}
		if _, err := a.lim.Admit(context.Background(), in); !errors.Is(err, limiter.ErrBlocked) {
			t.Fatalf("expected ErrBlocked after exact 500 remaining spent, got %v", err)
		}
	})

	// Zero-budget cap: TypeAccess(0) followed by late TypeAck(B1) must NEVER unblock
	t.Run("ZeroBudgetNeverUnblockedByLateAck", func(t *testing.T) {
		a := newTestAgent(t)
		a.applier.ApplyAccess(context.Background(), agentproto.Access{
			Version:    1,
			Policy:     agentproto.AccessPolicy{Enforce: true},
			Identities: []agentproto.Identity{{Identity: id, BudgetBytes: 1000}},
		})
		spend(t, a.lim, id, 400)
		b1, _ := a.spool.Write([]agentproto.TrafficItem{{Kind: agentproto.ItemIdentity, ID: id, Down: 400}}, now, now)
		a.flushSpool(context.Background())
		a.applier.ApplyAccess(context.Background(), agentproto.Access{
			Version:    2,
			Policy:     agentproto.AccessPolicy{Enforce: true},
			Identities: []agentproto.Identity{{Identity: id, BudgetBytes: 0}},
		})
		a.ackBatch(b1.BatchID)
		in := &session.Inbound{
			User:   &protocol.MemoryUser{Email: id},
			Source: xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 40001),
		}
		if _, err := a.lim.Admit(context.Background(), in); !errors.Is(err, limiter.ErrBlocked) {
			t.Fatalf("late ack unblocked 0-budget identity! got err=%v", err)
		}
	})
}

// Bug #8: Periodic CheckDNSEnv requires 2 consecutive failures before downgrading
// from healthy DNSNormal; and DoH probing prioritizes reachable domestic 223.5.5.5
// when 1.1.1.1 / 8.8.8.8 are unreachable.
func TestPeriodicDNSConsecutiveFailuresAndDoHOrdering(t *testing.T) {
	dir := t.TempDir()
	xr := xrayrt.New()
	defer xr.Stop()
	fwd := engine.New()
	defer fwd.Close()
	sys := &countSystem{}
	ap := NewApplier(dir, xr, fwd, sys, NewGuard())

	ctx := context.Background()
	ap.SetDNSEnv(ctx, agentproto.DNSEnv{Status: agentproto.DNSNormal})
	b := &agentproto.Bundle{
		Revision: 1,
		Cores: []agentproto.CoreConfig{{
			InstanceID: "ci1",
			Kind:       "xray",
			DNSAuto:    true,
			Config:     json.RawMessage(`{"outbounds":[{"protocol":"freedom","tag":"direct"}]}`),
		}},
	}
	b.Digest = b.ComputeDigest()
	if rep := ap.Apply(ctx, b); rep.Status != agentproto.StatusApplied {
		t.Fatalf("apply failed: %+v", rep)
	}
	if sys.applies.Load() != 1 {
		t.Fatalf("initial applies = %d, want 1", sys.applies.Load())
	}

	// Single transient failure must NOT downgrade or re-activate
	ap.CheckDNSEnv(ctx, agentproto.DNSEnv{Status: agentproto.DNSUnreachable})
	if ap.DNSStatus() != agentproto.DNSNormal || sys.applies.Load() != 1 {
		t.Fatalf("single transient failure downgraded DNS: status=%s applies=%d", ap.DNSStatus(), sys.applies.Load())
	}

	// Recovery resets the streak
	ap.CheckDNSEnv(ctx, agentproto.DNSEnv{Status: agentproto.DNSNormal})
	ap.CheckDNSEnv(ctx, agentproto.DNSEnv{Status: agentproto.DNSUnreachable})
	if ap.DNSStatus() != agentproto.DNSNormal || sys.applies.Load() != 1 {
		t.Fatalf("streak did not reset after normal check: status=%s applies=%d", ap.DNSStatus(), sys.applies.Load())
	}

	// Second consecutive failure DOES downgrade and re-apply
	ap.CheckDNSEnv(ctx, agentproto.DNSEnv{Status: agentproto.DNSUnreachable})
	if ap.DNSStatus() != agentproto.DNSUnreachable || sys.applies.Load() != 2 {
		t.Fatalf("two consecutive failures must downgrade: status=%s applies=%d", ap.DNSStatus(), sys.applies.Load())
	}

	// Recovery from broken back to normal applies immediately
	ap.CheckDNSEnv(ctx, agentproto.DNSEnv{Status: agentproto.DNSNormal})
	if ap.DNSStatus() != agentproto.DNSNormal || sys.applies.Load() != 3 {
		t.Fatalf("recovery to normal must apply immediately: status=%s applies=%d", ap.DNSStatus(), sys.applies.Load())
	}

	// DoH ordering: simulate Mainland China where 1.1.1.1 & 8.8.8.8 fail and 223.5.5.5 succeeds
	oldLookup := lookupIP
	oldProbe := probeDoH
	oldDoH := orderedDirectDoH()
	t.Cleanup(func() {
		lookupIP = oldLookup
		probeDoH = oldProbe
		dohMu.Lock()
		directDoH = oldDoH
		dohMu.Unlock()
	})
	lookupIP = func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return nil, errors.New("dns blocked")
	}
	probeDoH = func(_ context.Context, addr string) error {
		if addr == "223.5.5.5:443" {
			return nil
		}
		return errors.New("timeout")
	}
	env := DetectDNS(time.Second)
	if env.Status != agentproto.DNSUnreachable {
		t.Fatalf("expected unreachable, got %+v", env)
	}
	rendered, err := RenderCore(agentproto.CoreConfig{
		Config:  json.RawMessage(`{"outbounds":[{"tag":"direct","protocol":"freedom"}]}`),
		DNSAuto: true,
	}, "/c", "", nil, env.Status)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rendered, &parsed); err != nil {
		t.Fatal(err)
	}
	servers := parsed["dns"].(map[string]any)["servers"].([]any)
	if len(servers) != 3 || servers[0] != "https+local://223.5.5.5/dns-query" {
		t.Fatalf("expected 223.5.5.5 DoH first when 1.1.1.1/8.8.8.8 fail, got %v", servers)
	}
}

// applyLimits triggers an immediate non-blocking shipUsage when connected and
// user limits are present, and safely skips it when conn is nil or disconnected.
func TestApplyLimitsTriggersImmediateShipUsage(t *testing.T) {
	c := testConn(t, "http://127.0.0.1:18080")
	c.connected.Store(true)
	a := &Agent{
		conn:  c,
		lim:   limiter.New(),
		guard: NewGuard(),
		sent:  map[string]sentBatch{},
	}
	sh, err := a.lim.Admit(context.Background(), &session.Inbound{
		User:   &protocol.MemoryUser{Email: "u.usr1.n1"},
		Source: xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 40000),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()

	a.applyLimits(agentproto.Access{
		Limits: agentproto.AccessLimits{
			Users: map[string]agentproto.UserLimit{"usr1": {MaxIPs: 1}},
		},
	})

	select {
	case env := <-c.out:
		if env.Type != agentproto.TypeUsage {
			t.Fatalf("env.Type = %q, want %q", env.Type, agentproto.TypeUsage)
		}
		var u agentproto.UserUsage
		if err := env.Decode(&u); err != nil {
			t.Fatal(err)
		}
		got := u.Users["usr1"]
		if len(got.IPs) != 1 || got.IPs[0] != "198.51.100.1" || got.Limit.MaxIPs != 1 {
			t.Fatalf("unexpected immediate usage payload: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("applyLimits did not trigger immediate shipUsage")
	}

	// Nil conn must not panic.
	aNil := &Agent{lim: limiter.New(), guard: NewGuard()}
	aNil.applyLimits(agentproto.Access{
		Limits: agentproto.AccessLimits{
			Users: map[string]agentproto.UserLimit{"usr1": {MaxIPs: 1}},
		},
	})
}
