package limiter

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

func inbound(identity, ip string) *session.Inbound {
	return &session.Inbound{User: &protocol.MemoryUser{Email: identity},
		Source: net.TCPDestination(net.ParseAddress(ip), 40000), CanSpliceCopy: 2}
}

func TestConnectionAndDeviceLimits(t *testing.T) {
	l := New()
	clock := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return clock }
	l.SetLimits(map[string]UserLimit{"usr1": {MaxConns: 3, MaxIPs: 2}}, nil)
	ctx := context.Background()

	var open []interface{ Close() }
	admit := func(node, ip string) error {
		s, err := l.Admit(ctx, inbound("u.usr1."+node, ip))
		if err == nil {
			open = append(open, s)
		}
		return err
	}
	if err := admit("n1", "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	// limits are per user across all of the user's nodes on this server
	if err := admit("n2", "198.51.100.2"); err != nil {
		t.Fatal(err)
	}
	if err := admit("n1", "198.51.100.3"); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("third device must be rejected, got %v", err)
	}
	if err := admit("n1", "198.51.100.1"); err != nil {
		t.Fatalf("a known device may open more connections: %v", err)
	}
	if err := admit("n1", "198.51.100.1"); !errors.Is(err, ErrTooManyConns) {
		t.Fatalf("fourth connection must be rejected, got %v", err)
	}
	if got := l.Online()["usr1"]; got != 2 {
		t.Fatalf("online devices = %d", got)
	}
	// device 2 disconnects: its slot is kept for the grace period
	open[1].Close()
	if err := admit("n1", "198.51.100.3"); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("slot must stay reserved during the grace period, got %v", err)
	}
	clock = clock.Add(DeviceGrace + time.Second)
	if err := admit("n1", "198.51.100.3"); err != nil {
		t.Fatalf("slot must be free after the grace period: %v", err)
	}
	// other users are unaffected
	if _, err := l.Admit(ctx, inbound("u.usr2.n1", "203.0.113.9")); err != nil {
		t.Fatal(err)
	}
}

func TestKillSwitchStopsLiveConnections(t *testing.T) {
	l := New()
	s, err := l.Admit(context.Background(), inbound("u.usr1.n1", "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Downlink(1000); err != nil {
		t.Fatal(err)
	}
	l.SetBlocked(map[string]bool{"u.usr1.n1": true})
	if err := s.Downlink(1000); !errors.Is(err, ErrBlocked) {
		t.Fatalf("live connection must fail once blocked, got %v", err)
	}
	if _, err := l.Admit(context.Background(), inbound("u.usr1.n1", "198.51.100.1")); !errors.Is(err, ErrBlocked) {
		t.Fatalf("new connections must be rejected, got %v", err)
	}
	// internal link identities are only subject to the kill switch
	if s, err := l.Admit(context.Background(), inbound("l.lnk1", "198.51.100.7")); err != nil || s.Uplink(1<<20) != nil {
		t.Fatal("link identities must pass")
	}
}

func TestSpeedLimitIsSharedAndLive(t *testing.T) {
	l := New()
	// 2 Mbit/s = 250 KB/s down, shared by both connections of the user
	l.SetLimits(map[string]UserLimit{"usr1": {DownBps: 2_000_000}}, nil)
	ctx := context.Background()
	in1 := inbound("u.usr1.n1", "198.51.100.1")
	a, _ := l.Admit(ctx, in1)
	b, _ := l.Admit(ctx, inbound("u.usr1.n2", "198.51.100.1"))
	if in1.CanSpliceCopy != 3 {
		t.Fatal("rate-limited connections must not be spliced")
	}
	start := time.Now()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 25; i++ { // 25 * 8 KiB
			a.Downlink(8 << 10)
		}
		close(done)
	}()
	for i := 0; i < 25; i++ {
		b.Downlink(8 << 10)
	}
	<-done
	// 400 KiB total minus the initial burst (50 KiB) at 250 KB/s ≈ 1.4 s
	el := time.Since(start)
	if el < 1100*time.Millisecond || el > 2500*time.Millisecond {
		t.Fatalf("shared 2 Mbit/s limit took %v for 400 KiB", el)
	}
	// lifting the limit applies to the live connection immediately
	l.SetLimits(nil, nil)
	start = time.Now()
	for i := 0; i < 100; i++ {
		a.Downlink(64 << 10)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatal("unlimited transfer was throttled")
	}
}

func TestNodeLimitAppliesToAllUsers(t *testing.T) {
	l := New()
	l.SetLimits(nil, map[string]NodeLimit{"n1": {UpBps: 1_000_000}}) // 125 KB/s
	ctx := context.Background()
	a, _ := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1"))
	b, _ := l.Admit(ctx, inbound("u.usr2.n1", "198.51.100.2"))
	c, _ := l.Admit(ctx, inbound("u.usr3.n2", "198.51.100.3"))
	start := time.Now()
	for i := 0; i < 10; i++ {
		a.Uplink(8 << 10)
		b.Uplink(8 << 10)
	}
	// 160 KiB minus burst (32 KiB) at 125 KB/s ≈ 1.05 s
	if el := time.Since(start); el < 800*time.Millisecond {
		t.Fatalf("node limit not shared between users: %v", el)
	}
	start = time.Now()
	for i := 0; i < 50; i++ {
		c.Uplink(64 << 10)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatal("other nodes must not be limited")
	}
}

func TestBlockedRejectsUnknownAnonymousNot(t *testing.T) {
	l := New()
	if s, err := l.Admit(context.Background(), &session.Inbound{}); s != nil || err != nil {
		t.Fatal("anonymous inbounds (forward chains, socks without auth) are not shaped")
	}
	if _, _, ok := ParseIdentity("u.usr1"); ok {
		t.Fatal("malformed identity accepted")
	}
}

func TestPerNodeOverrideHasItsOwnQuota(t *testing.T) {
	l := New()
	// 1 connection on the user's nodes in general, 2 on n2, n3 explicitly unlimited
	l.SetLimits(map[string]UserLimit{"usr1": {MaxConns: 1}, "usr1/n2": {MaxConns: 2}, "usr1/n3": {}}, nil)
	ctx := context.Background()
	admit := func(node string) error {
		_, err := l.Admit(ctx, inbound("u.usr1."+node, "198.51.100.1"))
		return err
	}
	if err := admit("n1"); err != nil {
		t.Fatal(err)
	}
	if err := admit("n1"); !errors.Is(err, ErrTooManyConns) {
		t.Fatalf("n1 follows the user limit, got %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := admit("n2"); err != nil {
			t.Fatalf("n2 connection %d: %v", i, err)
		}
	}
	if err := admit("n2"); !errors.Is(err, ErrTooManyConns) {
		t.Fatalf("n2 has a quota of 2, got %v", err)
	}
	for i := 0; i < 5; i++ {
		if err := admit("n3"); err != nil {
			t.Fatalf("n3 is unlimited: %v", err)
		}
	}
	if got := l.Conns()["usr1"]; got != 1+2+5 {
		t.Fatalf("connections are reported per user: %d", got)
	}
}

func TestTrafficBudgetIsCountedLive(t *testing.T) {
	l := New()
	ctx := context.Background()
	id := "u.usr1.n1"
	l.SetBudgets(map[string]int64{id: 100, "u.usr2.n1": -1})
	s, err := l.Admit(ctx, inbound(id, "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Downlink(60); err != nil {
		t.Fatal(err)
	}
	if err := s.Uplink(60); !errors.Is(err, ErrBlocked) {
		t.Fatalf("the connection must end once the budget is used up, got %v", err)
	}
	if _, err := l.Admit(ctx, inbound(id, "198.51.100.1")); !errors.Is(err, ErrBlocked) {
		t.Fatalf("new connections must be refused, got %v", err)
	}
	// unlimited identities are never counted
	u2, err := l.Admit(ctx, inbound("u.usr2.n1", "198.51.100.2"))
	if err != nil || u2.Downlink(1<<30) != nil {
		t.Fatal("an unlimited identity must pass")
	}
	// a fresh budget from the panel does not yet include the 120 bytes counted since the last report
	l.SetBudgets(map[string]int64{id: 1000})
	if left := l.budgetOf(id).left.Load(); left != 880 {
		t.Fatalf("left %d, want 880", left)
	}
	l.Reported()
	l.SetBudgets(map[string]int64{id: 1000})
	if left := l.budgetOf(id).left.Load(); left != 1000 {
		t.Fatalf("after a report: left %d, want 1000", left)
	}
	// no longer listed: zero for one update, then forgotten
	l.SetBudgets(map[string]int64{})
	if _, err := l.Admit(ctx, inbound(id, "198.51.100.1")); !errors.Is(err, ErrBlocked) {
		t.Fatalf("an identity dropped by the panel must not become unlimited, got %v", err)
	}
	l.SetBudgets(map[string]int64{})
	if l.budgetOf(id) != nil {
		t.Fatal("dropped identities are forgotten at the next update")
	}
}

type nopRec struct {
	n     int
	host  string
	port  int
	netw  string
	proto string
}

func (r *nopRec) RecordRoute(_ string, host string, port int, network, protocol string, _, _ int64) {
	r.n++
	r.host, r.port, r.netw, r.proto = host, port, network, protocol
}

// TestLiveConnections: while monitoring is on, open connections are listed
// with their bytes so far and leave the list when they close.
func TestLiveConnections(t *testing.T) {
	l := New()
	rec := &nopRec{}
	l.SetRecorder(rec)
	s, err := l.Admit(context.Background(), inbound("u.usr1.n1", "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	s.Uplink(100)
	s.Downlink(2000)
	var got []Live
	l.Live(func(c Live) { got = append(got, c) })
	if len(got) != 1 || got[0].Identity != "u.usr1.n1" || got[0].IP != "198.51.100.1" || got[0].Up != 100 || got[0].Down != 2000 || got[0].ID == 0 {
		t.Fatalf("live: %+v", got)
	}
	s.Close()
	got = nil
	l.Live(func(c Live) { got = append(got, c) })
	if len(got) != 0 || rec.n != 1 {
		t.Fatalf("after close: %+v, recorded %d", got, rec.n)
	}
	// monitoring off: not listed
	l.SetRecorder(nil)
	s2, _ := l.Admit(context.Background(), inbound("u.usr1.n1", "198.51.100.1"))
	defer s2.Close()
	l.Live(func(c Live) { got = append(got, c) })
	if len(got) != 0 {
		t.Fatalf("listed without monitoring: %+v", got)
	}
}

// Bytes are counted per identity and client IP; a report resets them, and a
// closed connection's entry goes after its last report.
func TestTrafficPerIP(t *testing.T) {
	l := New()
	ctx := context.Background()
	in := inbound("u.usr1.n1", "198.51.100.7")
	s, err := l.Admit(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if in.CanSpliceCopy != 3 {
		t.Fatal("splicing would bypass the per-IP counts")
	}
	c := s.(*conn)
	_ = c.Uplink(100)
	_ = c.Downlink(900)
	s2, _ := l.Admit(ctx, inbound("u.usr1.n1", "203.0.113.9"))
	_ = s2.(*conn).Downlink(50)
	got := map[string][2]int64{}
	for _, it := range l.TakeIPs() {
		got[it.Identity+"|"+it.IP] = [2]int64{it.Up, it.Down}
	}
	if got["u.usr1.n1|198.51.100.7"] != [2]int64{100, 900} || got["u.usr1.n1|203.0.113.9"] != [2]int64{0, 50} || len(got) != 2 {
		t.Fatalf("per ip: %v", got)
	}
	if again := l.TakeIPs(); len(again) != 0 {
		t.Fatalf("not reset: %v", again)
	}
	s.Close()
	s2.Close()
	l.TakeIPs()
	if len(l.ips) != 0 {
		t.Fatalf("closed connections kept: %d", len(l.ips))
	}
}

func TestLoweredLimitsCutLiveConnections(t *testing.T) {
	l := New()
	clock := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return clock }
	ctx := context.Background()
	type sh interface {
		Downlink(int32) error
		Close()
	}
	var cs []sh
	for i, ip := range []string{"198.51.100.1", "198.51.100.1", "198.51.100.2", "198.51.100.3"} {
		s, err := l.Admit(ctx, inbound("u.usr1.n1", ip))
		if err != nil {
			t.Fatal(i, err)
		}
		cs = append(cs, s)
		clock = clock.Add(time.Second)
	}
	// two devices allowed: the newest device (198.51.100.3) is cut
	l.SetLimits(map[string]UserLimit{"usr1": {MaxIPs: 2}}, nil)
	if err := cs[3].Downlink(10); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("newest device must be cut, got %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := cs[i].Downlink(10); err != nil {
			t.Fatalf("conn %d must keep running: %v", i, err)
		}
	}
	if got := l.Online()["usr1"]; got != 2 {
		t.Fatalf("online devices = %d", got)
	}
	// two connections allowed: the newest of the remaining three is cut
	l.SetLimits(map[string]UserLimit{"usr1": {MaxIPs: 2, MaxConns: 2}}, nil)
	if err := cs[2].Downlink(10); !errors.Is(err, ErrTooManyConns) {
		t.Fatalf("newest connection must be cut, got %v", err)
	}
	if err := cs[0].Downlink(10); err != nil {
		t.Fatal(err)
	}
	// the cut connections no longer count: closing them changes nothing,
	// and one more connection is refused while two are open
	cs[2].Close()
	cs[3].Close()
	if _, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1")); !errors.Is(err, ErrTooManyConns) {
		t.Fatalf("limit must still hold, got %v", err)
	}
	cs[1].Close()
	if _, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1")); err != nil {
		t.Fatalf("a slot must be free after a close: %v", err)
	}
}
