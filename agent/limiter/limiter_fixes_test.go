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
