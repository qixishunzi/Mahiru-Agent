package limiter

import (
	"context"
	"testing"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
	"golang.org/x/time/rate"
)

const mbps = 1_000_000

// 持续超速: a user running at 160 Mbps for 3 seconds is held at 8 Mbps for
// 10 seconds, then gets their own limit back.
func TestAutoLimitSustained(t *testing.T) {
	l := New()
	clock := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return clock }
	l.SetAuto(map[string][]agentproto.AutoLimit{"usr1": {{Trigger: "sustained", ThresholdBps: 80 * mbps, LimitBps: 8 * mbps, DurationSec: 3, LimitSec: 10}}})
	if _, err := l.Admit(context.Background(), inbound("u.usr1.n1", "198.51.100.1")); err != nil {
		t.Fatal(err)
	}
	st := l.ustate["usr1"]
	l.AutoTick() // starts measuring
	second := func(bytes int64) {
		st.tickDown.Add(bytes)
		clock = clock.Add(time.Second)
		l.AutoTick()
	}
	second(20 << 20)
	second(20 << 20)
	if got := limitOf(&st.down); got != rate.Inf {
		t.Fatalf("2 s over the threshold is not enough: %v B/s", got)
	}
	second(20 << 20)
	if up, down := limitOf(&st.up), limitOf(&st.down); up != 1_000_000 || down != 1_000_000 {
		t.Fatalf("after 3 s: up %v down %v B/s, want 1e6", up, down)
	}
	if l.OnlineUsers()["usr1"].AutoUntil != clock.Add(10*time.Second).Unix() {
		t.Fatal("the slowdown is reported online")
	}
	for i := 0; i < 9; i++ {
		second(20 << 20) // still fast: no new judgement while slowed down
	}
	if got := limitOf(&st.down); got != 1_000_000 {
		t.Fatalf("still held at 9 s: %v", got)
	}
	second(0)
	if got := limitOf(&st.down); got != rate.Inf {
		t.Fatalf("restored after 10 s: %v", got)
	}
	// a dip resets the count
	second(20 << 20)
	second(20 << 20)
	second(0)
	second(20 << 20)
	if got := limitOf(&st.down); got != rate.Inf {
		t.Fatalf("not 3 s in a row: %v", got)
	}
}

// 窗口突发: three separate bursts within a minute trigger it; a user's own
// lower limit is never raised; per-node quotas are slowed down too.
func TestAutoLimitBurst(t *testing.T) {
	l := New()
	clock := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return clock }
	l.SetLimits(map[string]UserLimit{"usr1": {UpBps: 4 * mbps}, "usr1/n2": {DownBps: 100 * mbps}}, nil)
	l.SetAuto(map[string][]agentproto.AutoLimit{"usr1": {{Trigger: "burst", ThresholdBps: 80 * mbps, LimitBps: 8 * mbps, WindowSec: 60, Count: 3, LimitSec: 30}}})
	ctx := context.Background()
	if _, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Admit(ctx, inbound("u.usr1.n2", "198.51.100.1")); err != nil {
		t.Fatal(err)
	}
	st, nst := l.ustate["usr1"], l.ustate["usr1/n2"]
	l.AutoTick()
	second := func(bytes int64) {
		nst.tickDown.Add(bytes) // traffic on the node with its own quota counts for the user
		clock = clock.Add(time.Second)
		l.AutoTick()
	}
	for _, b := range []int64{20 << 20, 20 << 20, 0, 20 << 20, 0} {
		second(b)
	}
	if got := limitOf(&nst.down); got != 12_500_000 {
		t.Fatalf("two bursts are not enough: %v", got)
	}
	second(20 << 20)
	if got := limitOf(&nst.down); got != 1_000_000 {
		t.Fatalf("the node quota is slowed down too: %v", got)
	}
	if up, down := limitOf(&st.up), limitOf(&st.down); up != 500_000 || down != 1_000_000 {
		t.Fatalf("own 4 Mbps upload kept, download 8 Mbps: up %v down %v", up, down)
	}
	// rules removed: the slowdown ends at once
	l.SetAuto(nil)
	if got := limitOf(&st.down); got != rate.Inf {
		t.Fatalf("rules removed: %v", got)
	}
}

// Bug #7: High byte counts (> 1.15 GiB in a 1s tick) must not overflow int64
// when computing bits/sec in AutoTick.
func TestAutoLimitHighThroughputNoInt64Overflow(t *testing.T) {
	l := New()
	clock := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return clock }
	l.SetAuto(map[string][]agentproto.AutoLimit{
		"usr1": {{Trigger: "sustained", ThresholdBps: 1_000 * mbps, LimitBps: 100 * mbps, DurationSec: 1, LimitSec: 30}},
	})
	if _, err := l.Admit(context.Background(), inbound("u.usr1.n1", "198.51.100.1")); err != nil {
		t.Fatal(err)
	}
	st := l.ustate["usr1"]
	l.AutoTick() // baseline
	// 2 GiB in 1 second = 17.18 Gbps; previously (2<<30)*8*1e9 overflowed int64 to negative!
	st.tickDown.Add(2 << 30)
	clock = clock.Add(time.Second)
	l.AutoTick()
	if got := limitOf(&st.down); got != 12_500_000 { // 100 Mbps = 12.5 MB/s
		t.Fatalf("high throughput overflowed AutoTick rate calculation: got limit %v B/s, want 12500000", got)
	}
}
