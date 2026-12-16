package limiter

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

// [1.1] Admit always rejects u.__mahiru_blocked__ and __mahiru_blocked_* dummy accounts.
func TestAdmitAlwaysRejectsDummyBlockedIdentities(t *testing.T) {
	l := New()
	for _, id := range []string{"u.__mahiru_blocked__", "__mahiru_blocked_0123456789abcdef0123456789abcdef"} {
		if !l.IsBlocked(id) {
			t.Fatalf("IsBlocked(%q) = false, want true", id)
		}
		if _, err := l.Admit(context.Background(), inbound(id, "198.51.100.1")); !errors.Is(err, ErrBlocked) {
			t.Fatalf("Admit(%q) = %v, want ErrBlocked", id, err)
		}
	}
}

// [1.5] XUDP TimeoutOnly flows survive initial carrier context cancellation,
// while Close() immediately unblocks bucket.wait.
func TestXUDPTimeoutOnlySurvivesCarrierCancel(t *testing.T) {
	l := New()
	// 80 Kbit/s = 10 KB/s (burst 32 KiB)
	l.SetLimits(map[string]UserLimit{"usr1": {UpBps: 80_000}}, nil)

	carrierCtx, carrierCancel := context.WithCancel(context.Background())
	xudpCtx := session.ContextWithTimeoutOnly(carrierCtx, true)

	s, err := l.Admit(xudpCtx, inbound("u.usr1.n1", "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	// Carrier #1 closes immediately after mux handshake!
	carrierCancel()

	// Uplink exceeding burst (40 KiB > 32 KiB burst) waits in bucket.wait and MUST NOT fail with context.Canceled!
	if err := s.Uplink(40 << 10); err != nil {
		t.Fatalf("XUDP flow failed after carrier context cancelled: %v", err)
	}

	// Closing the shaper itself must unblock an in-flight wait immediately.
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.Uplink(64 << 10)
	}()
	time.Sleep(50 * time.Millisecond)
	s.Close()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected Uplink wait to abort when Shaper.Close() is called")
		}
	case <-time.After(time.Second):
		t.Fatal("Shaper.Close() did not unblock bucket.wait")
	}

	// Non-TimeoutOnly connection DOES abort when its connection ctx cancels.
	normalCtx, normalCancel := context.WithCancel(context.Background())
	s2, err := l.Admit(normalCtx, inbound("u.usr1.n1", "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	normalCancel()
	time.Sleep(20 * time.Millisecond)
	if err := s2.Uplink(64 << 10); err == nil {
		t.Fatal("expected normal connection wait to abort when ctx is cancelled")
	}
}

// [1.10] RouteObserver updates ConnRoute atomically with zero data races against Live() and Close().
func TestRouteObserverAtomicSnapshot(t *testing.T) {
	l := New()
	rec := &nopRec{}
	l.SetRecorder(rec)

	in := &session.Inbound{
		Tag:    "in-vless",
		User:   &protocol.MemoryUser{Email: "u.usr1.n1"},
		Source: net.TCPDestination(net.ParseAddress("198.51.100.1"), 50000),
	}
	origTarget := net.TCPDestination(net.ParseAddress("93.184.216.34"), 443)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{OriginalTarget: origTarget}})

	s, err := l.Admit(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	ro, ok := s.(dispatcher.RouteObserver)
	if !ok {
		t.Fatal("Shaper does not implement dispatcher.RouteObserver")
	}

	// Verify initial route before sniffing
	active := l.Active()
	if len(active) != 1 || active[0].Route.InboundTag != "in-vless" || active[0].Route.Host != "93.184.216.34" || active[0].Route.Port != 443 {
		t.Fatalf("initial route wrong: %+v", active)
	}

	// Concurrent OnRoute updates vs Live() readers (race detector check)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			ro.OnRoute(net.TCPDestination(net.DomainAddress("example.com"), 443), "tls", "out-proxy", "rule-1")
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			l.Live(func(c Live) {
				_ = c.Route.Host
				_ = c.Route.Protocol
			})
		}
	}()
	wg.Wait()

	active = l.Active()
	if active[0].Route.Host != "example.com" || active[0].Route.Protocol != "tls" ||
		active[0].Route.OutboundTag != "out-proxy" || active[0].Route.RuleTag != "rule-1" {
		t.Fatalf("updated route wrong: %+v", active[0].Route)
	}
	_ = s.Uplink(512)
	s.Close()
	if rec.n != 1 || rec.host != "example.com" || rec.port != 443 || rec.netw != "tcp" || rec.proto != "tls" {
		t.Fatalf("recorder got wrong route snapshot: %+v", rec)
	}
}

// [1.6a] SetBudgets upgrading an identity to unlimited (v < 0 or nil) never
// revokes live connections, while v == 0 enforces immediate cutoff.
func TestSetBudgetsUpgradeToUnlimitedAndReportedBytes(t *testing.T) {
	l := New()
	ctx := context.Background()
	id := "u.usr1.n1"
	l.SetBudgets(map[string]int64{id: 100})

	s, err := l.Admit(ctx, inbound(id, "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Downlink(80); err != nil {
		t.Fatal(err)
	}
	// Upgrade user to unlimited (v = -1): active connection must keep flowing way past 100 bytes!
	l.SetBudgets(map[string]int64{id: -1})
	if err := s.Downlink(1 << 20); err != nil {
		t.Fatalf("live connection cut off after upgrading to unlimited (-1): %v", err)
	}
	if _, err := l.Admit(ctx, inbound(id, "198.51.100.1")); err != nil {
		t.Fatalf("new connection rejected after upgrading to unlimited (-1): %v", err)
	}

	// Put budget back (500 bytes), spend 300, then disable enforcement via SetBudgets(nil)
	l.SetBudgets(map[string]int64{id: 500})
	if err := s.Downlink(300); err != nil {
		t.Fatal(err)
	}
	l.SetBudgets(nil)
	if err := s.Downlink(1 << 20); err != nil {
		t.Fatalf("live connection cut off after SetBudgets(nil): %v", err)
	}

	// Partial ReportedBytes only credits ACKed bytes, keeping remaining spooled bytes deducted
	l.SetBudgets(map[string]int64{id: 1000})
	if err := s.Uplink(400); err != nil { // unreported = 400
		t.Fatal(err)
	}
	l.ReportedBytes(map[string]int64{id: 150}) // 250 still un-ACKed in spool
	l.SetBudgets(map[string]int64{id: 1000})
	if left := l.budgetOf(id).left.Load(); left != 750 {
		t.Fatalf("left = %d, want 750 (250 spooled bytes must stay deducted)", left)
	}

	// Explicit v == 0 forces immediate 0 left
	l.SetBudgets(map[string]int64{id: 0})
	if err := s.Uplink(1); !errors.Is(err, ErrBlocked) {
		t.Fatalf("v == 0 must block immediately, got %v", err)
	}
}

// [1.6b] Stale disconnected devices past DeviceGrace cannot bypass MaxIPs when
// another device took the slot, and idle ustate/nstate entries are swept.
func TestStaleDeviceCannotBypassMaxIPsAndIdleSweep(t *testing.T) {
	l := New()
	clock := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return clock }
	l.SetLimits(map[string]UserLimit{"usr1": {MaxIPs: 1}}, nil)
	ctx := context.Background()

	// Device A connects and disconnects
	sA, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	sA.Close()

	// Advance past DeviceGrace; Device B is now active on another server (or locally)
	clock = clock.Add(DeviceGrace + 5*time.Second)
	l.SetCluster(agentproto.ClusterLimits{TTLSec: 30, Users: map[string]agentproto.ClusterUser{
		"usr1": {RemoteIPs: []string{"198.51.100.2"}},
	}})

	// Device A's grace expired before Device B took the only slot -> Device A MUST be rejected!
	if _, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1")); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("stale device A bypassed MaxIPs=1! got err=%v", err)
	}

	// Drain unread byte counters and advance past cluster TTL & DeviceGrace -> idle states swept!
	_ = l.Usage()
	_ = l.OnlineUsers()
	clock = clock.Add(DeviceGrace + 35*time.Second)
	l.AutoTick()
	l.ExpireCluster()
	if len(l.ustate) != 0 || len(l.nstate) != 0 {
		t.Fatalf("idle state leaked: ustate=%d nstate=%d", len(l.ustate), len(l.nstate))
	}
}

// OfflineBudget only caps unacknowledged bytes when offline; online users with
// remaining quota may download well past OfflineBudget without interruption.
func TestOfflineBudgetAppliesOnlyWhenOffline(t *testing.T) {
	l := New()
	ctx := context.Background()
	user := "u.usr1.n1"
	admin := "u.adm1.n1"
	l.SetBudgets(map[string]int64{user: 10_000, admin: -1})
	l.SetOfflineBudget(1_000)
	l.SetOffline(false)

	s, err := l.Admit(ctx, inbound(user, "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Online: 3x the offline budget passes without blocking.
	if err := s.Downlink(3_000); err != nil {
		t.Fatalf("online download blocked at 3000 bytes (budget 10000, offlineCap 1000): %v", err)
	}
	// Simulate panel acknowledging the 3000 bytes.
	l.ReportedBytes(map[string]int64{user: 3_000})

	// Agent goes offline: limited user gets up to OfflineBudget (1000 bytes), then blocks.
	l.SetOffline(true)
	if err := s.Downlink(800); err != nil {
		t.Fatalf("offline traffic under offlineCap blocked: %v", err)
	}
	if err := s.Downlink(300); !errors.Is(err, ErrBlocked) {
		t.Fatalf("offline traffic above offlineCap = %v, want ErrBlocked", err)
	}
	if _, err := l.Admit(ctx, inbound(user, "198.51.100.1")); !errors.Is(err, ErrBlocked) {
		t.Fatalf("new conn while offlineCap exceeded = %v, want ErrBlocked", err)
	}
	// Unlimited identity (admin / unlimited plan) is never capped by offlineCap.
	sa, err := l.Admit(ctx, inbound(admin, "198.51.100.2"))
	if err != nil || sa.Downlink(5_000) != nil {
		t.Fatalf("unlimited identity blocked while offline: %v", err)
	}
	sa.Close()

	// Panel reconnects and acknowledges: user resumes up to actual remaining quota.
	l.SetOffline(false)
	l.ReportedBytes(map[string]int64{user: 1_100})
	s2, err := l.Admit(ctx, inbound(user, "198.51.100.1"))
	if err != nil {
		t.Fatalf("reconnected user still blocked: %v", err)
	}
	defer s2.Close()
	if err := s2.Downlink(5_000); err != nil {
		t.Fatalf("resumed online download failed: %v", err)
	}
	// Exceeding actual remaining quota (10000 - 3000 - 1100 - 5000 = 900 left) STILL blocks online.
	if err := s2.Downlink(1_000); !errors.Is(err, ErrBlocked) {
		t.Fatalf("exceeding actual remaining quota online = %v, want ErrBlocked", err)
	}
}

// Bug #3a: AckedAfterBudget restores double-deducted bytes capped at panelBudget,
// while ReportedBytes only decrements unreported.
func TestAckedAfterBudgetAndReportedBytesOrderings(t *testing.T) {
	l := New()
	id := "u.usr1.n1"
	ctx := context.Background()

	// Ordering 1: Ack BEFORE SetBudgets (ReportedBytes only)
	l.SetBudgets(map[string]int64{id: 1000})
	s, err := l.Admit(ctx, inbound(id, "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Downlink(400); err != nil { // B1
		t.Fatal(err)
	}
	if err := s.Downlink(100); err != nil { // new traffic after B1
		t.Fatal(err)
	}
	l.ReportedBytes(map[string]int64{id: 400})
	l.SetBudgets(map[string]int64{id: 600})
	if left, unrep := l.budgetOf(id).left.Load(), l.budgetOf(id).unreported.Load(); left != 500 || unrep != 100 {
		t.Fatalf("ack-before-budget: left=%d unrep=%d, want 500/100", left, unrep)
	}

	// Ordering 2: SetBudgets BEFORE Ack (AckedAfterBudget restores double-deducted B2)
	if err := s.Downlink(200); err != nil { // unreported = 300, left = 300
		t.Fatal(err)
	}
	// Panel ingested 300 (100+200) -> remaining = 300; SetBudgets arrives before Ack -> left = 300 - 300 = 0
	l.SetBudgets(map[string]int64{id: 300})
	if left := l.budgetOf(id).left.Load(); left != 0 {
		t.Fatalf("expected temporary left=0 before ack, got %d", left)
	}
	l.AckedAfterBudget(map[string]int64{id: 300})
	if left, unrep := l.budgetOf(id).left.Load(), l.budgetOf(id).unreported.Load(); left != 300 || unrep != 0 {
		t.Fatalf("budget-before-ack: left=%d unrep=%d, want 300/0", left, unrep)
	}

	// Cap check: AckedAfterBudget never exceeds panelBudget (and never unblocks v == 0)
	if err := s.Downlink(150); err != nil {
		t.Fatal(err)
	}
	l.SetBudgets(map[string]int64{id: 0})
	l.AckedAfterBudget(map[string]int64{id: 150})
	if left := l.budgetOf(id).left.Load(); left != 0 {
		t.Fatalf("0-budget identity credited by AckedAfterBudget: left=%d", left)
	}
}

// Bug #4: Concurrent bucket.set (shrinking/growing/removing limits) vs bucket.wait
// never returns "exceeds limiter's burst", and setting the same rate is a no-op.
func TestBucketConcurrentSetAndWaitNoBurstRace(t *testing.T) {
	var b bucket
	b.set(100_000_000) // 100 Mbps (burst ~2.5 MiB)
	ptrBefore := b.lim.Load()
	b.set(100_000_000) // identical rate -> preserves existing rateState/tokens
	if b.lim.Load() != ptrBefore {
		t.Fatal("setting identical bitsPerSec replaced rateState instead of preserving tokens")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	errCh := make(chan error, 8)
	var wg sync.WaitGroup
	// Rapidly flip between high burst (100 Mbps), low burst (10 Mbps), and unlimited (0)
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		rates := []int64{100_000_000, 10_000_000, 0, 50_000_000, 2_000_000}
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				b.set(rates[i%len(rates)])
			}
		}
	}()
	// Concurrent waiters transferring chunks larger than the minimum 32 KiB burst
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				if err := b.wait(ctx, 64<<10); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	time.Sleep(150 * time.Millisecond)
	close(stop)
	b.set(0) // let any remaining waits finish immediately
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("bucket.wait failed under concurrent set: %v", err)
	}
}

// Bug #5: Normal TCP half-close calling Close() does not cancel sctx for an
// in-flight rate-limited transfer on the other direction, whereas cutBy() and
// parent context cancellation abort immediately.
func TestHalfCloseDoesNotCancelRateLimitedTransfer(t *testing.T) {
	l := New()
	// 800 Kbit/s = 100 KB/s (burst 32 KiB) -> 48 KiB waits ~160ms
	l.SetLimits(map[string]UserLimit{"usr1": {DownBps: 800_000}}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.Downlink(48 << 10)
	}()
	time.Sleep(30 * time.Millisecond)
	// Simulate TCP half-close on uplink calling Shaper.Close() while downlink is waiting in bucket.wait
	s.Close()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("half-close Close() prematurely canceled in-flight Downlink: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Downlink timed out after half-close")
	}

	// cutBy (limit lowered) MUST still abort an in-flight wait immediately
	l.SetLimits(map[string]UserLimit{"usr1": {DownBps: 80_000, MaxConns: 2}}, nil)
	s2, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	s3, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	cutCh := make(chan error, 1)
	go func() {
		cutCh <- s3.Downlink(64 << 10)
	}()
	time.Sleep(30 * time.Millisecond)
	l.SetLimits(map[string]UserLimit{"usr1": {DownBps: 80_000, MaxConns: 1}}, nil) // cuts newest conn s3
	select {
	case err := <-cutCh:
		if !errors.Is(err, ErrTooManyConns) {
			t.Fatalf("cut connection returned %v, want ErrTooManyConns", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cutBy did not immediately abort in-flight Downlink wait")
	}
}

// Bug #7 + usageIPGrace: DeviceGrace is 20s and usageIPGrace is 15s.
// For MaxIPs > 0 users, Usage() keeps recently closed IPs visible for usageIPGrace
// (so short-lived browsing requests cannot bypass cross-server MaxIPs), drops them
// from Usage() after usageIPGrace, and prunes them locally after DeviceGrace.
// For speed-only users (MaxIPs == 0), Usage() only reports active IPs (d.conns > 0).
func TestDeviceGraceAndUsageIPGrace(t *testing.T) {
	if DeviceGrace != 20*time.Second {
		t.Fatalf("DeviceGrace = %v, want 20s", DeviceGrace)
	}
	if usageIPGrace != 15*time.Second || usageIPGrace > DeviceGrace {
		t.Fatalf("usageIPGrace = %v, want 15s (<= DeviceGrace)", usageIPGrace)
	}
	l := New()
	clock := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return clock }
	l.SetLimits(map[string]UserLimit{
		"usr1": {MaxIPs: 2},
		"usr2": {UpBps: 1_000_000}, // no MaxIPs
	}, nil)
	ctx := context.Background()

	s1, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	s2, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.2"))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	u2s1, err := l.Admit(ctx, inbound("u.usr2.n1", "203.0.113.1"))
	if err != nil {
		t.Fatal(err)
	}
	u2s2, err := l.Admit(ctx, inbound("u.usr2.n1", "203.0.113.2"))
	if err != nil {
		t.Fatal(err)
	}
	defer u2s2.Close()
	_ = l.Usage()

	// Close IP 1 for both users.
	s1.Close()
	u2s1.Close()

	// At +10s (<= usageIPGrace 15s):
	// - usr1 (MaxIPs > 0) STILL reports closed IP 1 so other servers enforce MaxIPs.
	// - usr2 (MaxIPs == 0) only reports active IP 2.
	clock = clock.Add(10 * time.Second)
	u := l.Usage()
	got1 := u.Users["usr1"]
	if len(got1.IPs) != 2 || got1.IPs[0] != "198.51.100.1" || got1.IPs[1] != "198.51.100.2" {
		t.Fatalf("MaxIPs user within usageIPGrace: got %v, want [198.51.100.1 198.51.100.2]", got1.IPs)
	}
	got2 := u.Users["usr2"]
	if len(got2.IPs) != 1 || got2.IPs[0] != "203.0.113.2" {
		t.Fatalf("non-MaxIPs user reported idle IP: got %v, want [203.0.113.2]", got2.IPs)
	}

	// At +16s (> usageIPGrace 15s, still <= DeviceGrace 20s):
	// - usr1 no longer reports closed IP 1 in Usage(),
	// - BUT IP 1 still reserves its local DeviceGrace slot against a 3rd IP.
	clock = clock.Add(6 * time.Second)
	u = l.Usage()
	got1 = u.Users["usr1"]
	if len(got1.IPs) != 1 || got1.IPs[0] != "198.51.100.2" {
		t.Fatalf("MaxIPs user past usageIPGrace: got %v, want [198.51.100.2]", got1.IPs)
	}
	if _, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.3")); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("3rd device admitted before DeviceGrace elapsed: got %v, want ErrTooManyDevices", err)
	}

	// At +21s (> DeviceGrace 20s): closed IP 1 is pruned and 3rd IP is admitted.
	clock = clock.Add(5 * time.Second)
	s3, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.3"))
	if err != nil {
		t.Fatalf("3rd device rejected after DeviceGrace elapsed: %v", err)
	}
	s3.Close()
}

// Cross-server SetCluster immediately cuts surplus local connections
// deterministically (lexicographically first MaxIPs kept across all servers)
// and deletes cut IPs from devState.devices so they cannot reuse a grace slot.
func TestCrossServerSetClusterDeterministicEnforcement(t *testing.T) {
	ctx := context.Background()
	clock := time.Unix(1_800_000_000, 0)

	// Server A has IP 198.51.100.1; Server B has IP 198.51.100.2.
	srvA := New()
	srvB := New()
	srvA.now = func() time.Time { return clock }
	srvB.now = func() time.Time { return clock }

	// Both servers initially admit one device while MaxIPs = 1 (before cluster sync).
	srvA.SetLimits(map[string]UserLimit{"usr1": {MaxIPs: 1}}, nil)
	srvB.SetLimits(map[string]UserLimit{"usr1": {MaxIPs: 1}}, nil)

	connA, err := srvA.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1"))
	if err != nil {
		t.Fatalf("srvA admit: %v", err)
	}
	defer connA.Close()
	connB, err := srvB.Admit(ctx, inbound("u.usr1.n1", "198.51.100.2"))
	if err != nil {
		t.Fatalf("srvB admit: %v", err)
	}
	defer connB.Close()

	// Panel delivers remote IPs to both servers.
	srvA.SetCluster(agentproto.ClusterLimits{TTLSec: 15, Users: map[string]agentproto.ClusterUser{
		"usr1": {RemoteIPs: []string{"198.51.100.2"}},
	}})
	srvB.SetCluster(agentproto.ClusterLimits{TTLSec: 15, Users: map[string]agentproto.ClusterUser{
		"usr1": {RemoteIPs: []string{"198.51.100.1"}},
	}})

	// Deterministic keep-set of size 1 is {"198.51.100.1"}:
	// Server A keeps connA alive; Server B immediately cuts connB.
	if err := connA.Downlink(100); err != nil {
		t.Fatalf("srvA should keep lexicographically smaller IP alive, got %v", err)
	}
	if err := connB.Downlink(100); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("srvB should immediately cut surplus IP with ErrTooManyDevices, got %v", err)
	}
	if got := srvB.Online()["usr1"]; got != 0 {
		t.Fatalf("srvB online devices = %d, want 0", got)
	}
	// Cut IP must be deleted from devState.devices (cannot reuse a grace slot).
	if _, err := srvB.Admit(ctx, inbound("u.usr1.n1", "198.51.100.2")); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("cut IP re-admitted via grace slot on srvB: got %v, want ErrTooManyDevices", err)
	}

	// Lowering MaxIPs via SetLimits when cluster state is already installed also cuts surplus IP.
	srvC := New()
	srvC.now = func() time.Time { return clock }
	srvC.SetLimits(map[string]UserLimit{"usr1": {MaxIPs: 2}}, nil)
	connC, err := srvC.Admit(ctx, inbound("u.usr1.n1", "198.51.100.9"))
	if err != nil {
		t.Fatal(err)
	}
	defer connC.Close()
	srvC.SetCluster(agentproto.ClusterLimits{TTLSec: 15, Users: map[string]agentproto.ClusterUser{
		"usr1": {RemoteIPs: []string{"198.51.100.1"}},
	}})
	if err := connC.Downlink(50); err != nil {
		t.Fatalf("with MaxIPs=2 both devices should stay alive, got %v", err)
	}
	srvC.SetLimits(map[string]UserLimit{"usr1": {MaxIPs: 1}}, nil)
	if err := connC.Downlink(50); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("lowering MaxIPs=1 with remote IP should cut local surplus IP, got %v", err)
	}

	// Idle grace IP on Server D (larger IP) is also evicted on SetCluster so it
	// cannot reconnect via grace while smaller IP is active remotely.
	srvD := New()
	srvD.now = func() time.Time { return clock }
	srvD.SetLimits(map[string]UserLimit{"usr1": {MaxIPs: 1}}, nil)
	connD, err := srvD.Admit(ctx, inbound("u.usr1.n1", "198.51.100.5"))
	if err != nil {
		t.Fatal(err)
	}
	connD.Close() // now idle within DeviceGrace
	clock = clock.Add(2 * time.Second)
	srvD.SetCluster(agentproto.ClusterLimits{TTLSec: 15, Users: map[string]agentproto.ClusterUser{
		"usr1": {RemoteIPs: []string{"198.51.100.1"}},
	}})
	if _, err := srvD.Admit(ctx, inbound("u.usr1.n1", "198.51.100.5")); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("idle grace IP bypassed cluster MaxIPs=1: got %v, want ErrTooManyDevices", err)
	}
}

// Per-node speed/conn overrides ("uid/nodeA") share the user's unified base
// device pool ("uid") for MaxIPs, cluster enforcement, Online/OnlineUsers, and Usage.
func TestPerNodeOverrideUnifiedMaxIPsAndUsage(t *testing.T) {
	l := New()
	clock := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return clock }
	ctx := context.Background()

	// Global MaxIPs=1 on usr1; per-node speed override on nodeA (no MaxIPs set on nodeA).
	l.SetLimits(map[string]UserLimit{
		"usr1":       {MaxIPs: 1},
		"usr1/nodeA": {UpBps: 1_000_000, MaxConns: 5},
	}, nil)

	// Device 1 connects on nodeA (per-node override).
	cA1, err := l.Admit(ctx, inbound("u.usr1.nodeA", "198.51.100.1"))
	if err != nil {
		t.Fatalf("admit IP1 on nodeA: %v", err)
	}
	// Device 2 on nodeB MUST be rejected (unified MaxIPs=1 across nodeA and nodeB).
	if _, err := l.Admit(ctx, inbound("u.usr1.nodeB", "198.51.100.2")); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("IP2 on nodeB bypassed MaxIPs=1 held on nodeA: got %v, want ErrTooManyDevices", err)
	}
	// Device 2 on nodeA MUST also be rejected.
	if _, err := l.Admit(ctx, inbound("u.usr1.nodeA", "198.51.100.2")); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("IP2 on nodeA bypassed MaxIPs=1: got %v, want ErrTooManyDevices", err)
	}
	// Same Device 1 on nodeB succeeds and is NOT double-counted in Online()/OnlineUsers().
	cB1, err := l.Admit(ctx, inbound("u.usr1.nodeB", "198.51.100.1"))
	if err != nil {
		t.Fatalf("same IP1 on nodeB should succeed: %v", err)
	}
	if got := l.Online()["usr1"]; got != 1 {
		t.Fatalf("Online() double-counted unified device: got %d, want 1", got)
	}
	ou := l.OnlineUsers()["usr1"]
	if ou.Conns != 2 || len(ou.IPs) != 1 || ou.IPs[0] != "198.51.100.1" || ou.Nodes["nodeA"] != 1 || ou.Nodes["nodeB"] != 1 {
		t.Fatalf("OnlineUsers() wrong: %+v", ou)
	}

	// Close nodeB connection so ONLY nodeA (override) has an open connection.
	cB1.Close()
	if got := l.Online()["usr1"]; got != 1 {
		t.Fatalf("Online() after closing nodeB conn = %d, want 1", got)
	}
	// Usage() MUST still report usr1's device held on nodeA.
	u := l.Usage()
	gotUse, ok := u.Users["usr1"]
	if !ok || len(gotUse.IPs) != 1 || gotUse.IPs[0] != "198.51.100.1" || gotUse.Limit.MaxIPs != 1 {
		t.Fatalf("Usage() missed device on per-node override: %+v", u.Users)
	}

	// Cross-server SetCluster cuts the open connection on uid/nodeA when a smaller
	// remote IP holds the single MaxIPs slot.
	l.SetCluster(agentproto.ClusterLimits{TTLSec: 15, Users: map[string]agentproto.ClusterUser{
		"usr1": {RemoteIPs: []string{"10.0.0.1"}},
	}})
	if err := cA1.Downlink(100); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("SetCluster did not cut connection on uid/nodeA: got %v, want ErrTooManyDevices", err)
	}
	cA1.Close()

	// SetLimits lowering MaxIPs enforces uid even when ONLY uid/nodeA has open conns.
	l2 := New()
	l2.now = func() time.Time { return clock }
	l2.SetLimits(map[string]UserLimit{
		"usr1/nodeA": {UpBps: 1_000_000},
	}, nil)
	nA1, err := l2.Admit(ctx, inbound("u.usr1.nodeA", "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer nA1.Close()
	clock = clock.Add(time.Second)
	nA2, err := l2.Admit(ctx, inbound("u.usr1.nodeA", "198.51.100.2"))
	if err != nil {
		t.Fatal(err)
	}
	defer nA2.Close()
	// Lower base usr1 MaxIPs to 1 while only usr1/nodeA has open connections.
	l2.SetLimits(map[string]UserLimit{
		"usr1":       {MaxIPs: 1},
		"usr1/nodeA": {UpBps: 1_000_000},
	}, nil)
	if err := nA1.Downlink(10); err != nil {
		t.Fatalf("oldest device on nodeA should remain open, got %v", err)
	}
	if err := nA2.Downlink(10); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("newest device on nodeA should be cut when base MaxIPs drops to 1, got %v", err)
	}

	// User with ONLY a uid/nodeA MaxIPs limit still reports devices cleanly in Usage().
	l3 := New()
	l3.now = func() time.Time { return clock }
	l3.SetLimits(map[string]UserLimit{
		"usr1/nodeA": {MaxIPs: 1, UpBps: 1_000_000},
	}, nil)
	c3, err := l3.Admit(ctx, inbound("u.usr1.nodeA", "198.51.100.7"))
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	u3 := l3.Usage()
	if got := u3.Users["usr1"]; len(got.IPs) != 1 || got.IPs[0] != "198.51.100.7" || got.Limit.MaxIPs != 1 {
		t.Fatalf("Usage() for override-only MaxIPs user = %+v", u3.Users)
	}
}
