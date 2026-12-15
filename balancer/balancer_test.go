package balancer

import (
	"testing"
	"time"
)

func targets(ws ...int) []*Target {
	var out []*Target
	for i, w := range ws {
		out = append(out, NewTarget(string(rune('a'+i))+":1", w, false))
	}
	return out
}

func TestWeightedRoundRobinDistribution(t *testing.T) {
	b := New(WeightedRoundRobin, targets(5, 1, 1), 0)
	count := map[string]int{}
	for i := 0; i < 700; i++ {
		count[b.Pick("1.1.1.1:1").Addr]++
	}
	if count["a:1"] != 500 || count["b:1"] != 100 || count["c:1"] != 100 {
		t.Fatalf("smooth WRR distribution wrong: %v", count)
	}
}

func TestHealthStateMachineAndFailover(t *testing.T) {
	ts := targets(1, 1)
	b := New(Failover, ts, 0)
	cfg := HealthConfig{Rise: 2, Fall: 3}
	if b.Pick("x").Addr != "a:1" {
		t.Fatal("failover must prefer the first target")
	}
	for i := 0; i < 2; i++ {
		ts[0].Report(false, 0, cfg)
	}
	if !ts[0].Healthy() {
		t.Fatal("must stay healthy before fall threshold")
	}
	if !ts[0].Report(false, 0, cfg) || ts[0].Healthy() {
		t.Fatal("third failure must mark unhealthy")
	}
	if b.Pick("x").Addr != "b:1" {
		t.Fatal("must fail over to b")
	}
	ts[0].Report(true, time.Millisecond, cfg)
	if ts[0].Healthy() {
		t.Fatal("one success must not recover (rise=2)")
	}
	ts[0].Report(true, time.Millisecond, cfg)
	if !ts[0].Healthy() || b.Pick("x").Addr != "a:1" {
		t.Fatal("must recover after rise successes")
	}
}

func TestCooldown(t *testing.T) {
	ts := targets(1)
	cfg := HealthConfig{Rise: 1, Fall: 1, Cooldown: 50 * time.Millisecond}
	ts[0].Report(false, 0, cfg)
	ts[0].Report(true, time.Millisecond, cfg)
	if ts[0].Healthy() {
		t.Fatal("cooldown must keep target out of rotation")
	}
	time.Sleep(60 * time.Millisecond)
	if !ts[0].Healthy() {
		t.Fatal("target must return after cooldown")
	}
}

func TestBackupOnlyWhenPrimariesDown(t *testing.T) {
	ts := []*Target{NewTarget("p:1", 1, false), NewTarget("b:1", 1, true)}
	b := New(RoundRobin, ts, 0)
	for i := 0; i < 10; i++ {
		if b.Pick("x").Addr != "p:1" {
			t.Fatal("backup used while primary healthy")
		}
	}
	ts[0].Report(false, 0, HealthConfig{Fall: 1})
	if b.Pick("x").Addr != "b:1" {
		t.Fatal("backup not used")
	}
	ts[1].Report(false, 0, HealthConfig{Fall: 1})
	if b.Pick("x") != nil {
		t.Fatal("expected nil when everything is down")
	}
}

func TestSourceHashStable(t *testing.T) {
	b := New(SourceHash, targets(1, 1, 1, 1), 0)
	first := b.Pick("10.0.0.7:5555").Addr
	for p := 0; p < 50; p++ {
		if got := b.Pick("10.0.0.7:" + string(rune('0'+p%10))).Addr; got != first {
			t.Fatalf("source hash must ignore port: %s vs %s", got, first)
		}
	}
}

func TestLowestLatencyHysteresis(t *testing.T) {
	ts := targets(1, 1)
	cfg := HealthConfig{}
	ts[0].Report(true, 100*time.Millisecond, cfg)
	ts[1].Report(true, 90*time.Millisecond, cfg)
	b := New(LowestLatency, ts, 20)
	first := b.Pick("x")
	if first.Addr != "b:1" {
		t.Fatalf("expected b first, got %s", first.Addr)
	}
	// a becomes slightly better (within hysteresis): stay on b
	ts[0].latency.Store(85)
	if b.Pick("x").Addr != "b:1" {
		t.Fatal("hysteresis violated")
	}
	ts[0].latency.Store(40)
	if b.Pick("x").Addr != "a:1" {
		t.Fatal("must switch when clearly better")
	}
}

func TestLeastConn(t *testing.T) {
	ts := targets(1, 1)
	ts[0].Acquire()
	ts[0].Acquire()
	b := New(LeastConn, ts, 0)
	if b.Pick("x").Addr != "b:1" {
		t.Fatal("least conn wrong")
	}
}

func TestNegativeScoreHysteresis(t *testing.T) {
	// High weights make Score cost negative (e.g. 20 - 10*10 = -80).
	ts := targets(10, 10)
	cfg := HealthConfig{}
	ts[0].Report(true, 20*time.Millisecond, cfg) // cost = -80
	ts[1].Report(true, 18*time.Millisecond, cfg) // cost = -82
	b := New(Score, ts, 20)
	if got := b.Pick("x").Addr; got != "b:1" {
		t.Fatalf("expected b:1 first, got %s", got)
	}
	// Tiny improvement on a:1 (17ms => cost -83 vs b:1 -82, within 20% margin 16.4) must NOT flap.
	ts[0].latency.Store(17)
	if got := b.Pick("x").Addr; got != "b:1" {
		t.Fatalf("negative score inverted hysteresis and flapped to %s", got)
	}
	// Large improvement via higher weight on a:1 (cost -183 < -82 - 16.4) switches cleanly.
	ts[0].Weight = 20
	if got := b.Pick("x").Addr; got != "a:1" {
		t.Fatalf("expected switch to a:1 when clearly better, got %s", got)
	}
}

// Bug #9c: Passive failures trip a cooldown (downUntil) so targets automatically
// become eligible for retry instead of staying permanently blackholed.
func TestPassiveCooldownAutoRecovery(t *testing.T) {
	ts := targets(1, 1)
	b := New(Failover, ts, 0)
	cfg := HealthConfig{Fall: 2, Cooldown: 60 * time.Millisecond, Passive: true}

	ts[0].Report(false, 0, cfg)
	if !ts[0].Healthy() {
		t.Fatal("must stay healthy before Fall")
	}
	ts[0].Report(false, 0, cfg)
	if ts[0].Healthy() {
		t.Fatal("must become unhealthy at Fall")
	}
	if b.Pick("x").Addr != "b:1" {
		t.Fatal("must fail over to b during passive cooldown")
	}
	time.Sleep(75 * time.Millisecond)
	if !ts[0].Healthy() {
		t.Fatal("passive target must auto-reenter rotation after cooldown")
	}
	if b.Pick("x").Addr != "a:1" {
		t.Fatal("failover should retry a after passive cooldown")
	}
	// A failed retry puts it right back into cooldown
	ts[0].Report(false, 0, cfg)
	if ts[0].Healthy() {
		t.Fatal("failed retry must re-arm passive cooldown")
	}
	time.Sleep(75 * time.Millisecond)
	// A successful retry recovers it permanently
	ts[0].Report(true, time.Millisecond, cfg)
	if !ts[0].Healthy() || ts[0].Fails() != 0 {
		t.Fatal("successful retry must clear failures and restore healthy state")
	}
}

// Bug #9c: When all targets are unhealthy, PickOrFallback selects the
// least-recently-failed target and rotates on subsequent failures.
func TestPickOrFallbackLeastRecentlyFailed(t *testing.T) {
	ts := targets(1, 1)
	b := New(RoundRobin, ts, 0)
	cfg := HealthConfig{Fall: 1, Cooldown: time.Minute, Passive: true}

	ts[0].Report(false, 0, cfg) // failed first
	ts[1].Report(false, 0, cfg) // failed second

	if b.Pick("x") != nil {
		t.Fatal("Pick must still return nil when all targets are unhealthy")
	}
	first := b.PickOrFallback("x")
	if first == nil || first.Addr != "a:1" {
		t.Fatalf("expected least-recently-failed a:1, got %v", first)
	}
	// If a:1 fails again, b:1 is now least-recently-failed
	first.Report(false, 0, cfg)
	second := b.PickOrFallback("x")
	if second == nil || second.Addr != "b:1" {
		t.Fatalf("expected rotation to b:1 after a:1 failed again, got %v", second)
	}
}
