// Package balancer implements target selection strategies and the health
// state machine (rise/fall thresholds, circuit breaker cooldown, hysteresis)
// shared by the forward engine and the panel-side simulation.
package balancer

import (
	"hash/fnv"
	"math"
	"math/rand/v2"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Strategies.
const (
	RoundRobin         = "round_robin"
	WeightedRoundRobin = "weighted_round_robin"
	Random             = "random"
	WeightedRandom     = "weighted_random"
	LeastConn          = "least_conn"
	LowestLatency      = "lowest_latency"
	Failover           = "failover"
	ConsistentHash     = "consistent_hash"
	SourceHash         = "source_hash"
	MostRemainTraffic  = "most_remaining_traffic"
	MostRemainBW       = "most_remaining_bandwidth"
	ResetCycle         = "reset_cycle"
	Score              = "score"
)

// Strategies lists all strategies.
var Strategies = []string{RoundRobin, WeightedRoundRobin, Random, WeightedRandom, LeastConn, LowestLatency, Failover,
	ConsistentHash, SourceHash, MostRemainTraffic, MostRemainBW, ResetCycle, Score}

const defaultPassiveCooldown = 30 * time.Second

var failSeq atomic.Uint64

// Target is one upstream.
type Target struct {
	Addr   string
	Weight int
	Backup bool

	active  atomic.Int64
	latency atomic.Int64 // ms, EWMA
	lossX   atomic.Int64 // loss % * 100, EWMA

	mu            sync.Mutex
	healthy       bool
	fails, succs  int
	cooldownUntil time.Time
	downUntil     time.Time // passive failure cooldown: eligible for retry once expired
	lastFail      time.Time // most recent failure time (for all-unhealthy fallback)
	lastFailSeq   uint64    // monotonic tie-breaker for lastFail
	currentWeight int       // smooth WRR state
	totalChecks   int
	okChecks      int
}

// NewTarget creates a target that starts healthy.
func NewTarget(addr string, weight int, backup bool) *Target {
	if weight <= 0 {
		weight = 1
	}
	return &Target{Addr: addr, Weight: weight, Backup: backup, healthy: true}
}

// Healthy reports the current health.
func (t *Target) Healthy() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if !t.healthy {
		if !t.downUntil.IsZero() && !now.Before(t.downUntil) {
			return true
		}
		return false
	}
	return now.After(t.cooldownUntil)
}

func (t *Target) lastFailure() (time.Time, uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lastFail, t.lastFailSeq
}

// Active returns active connections.
func (t *Target) Active() int64 { return t.active.Load() }

// Acquire / Release track active connections.
func (t *Target) Acquire() { t.active.Add(1) }
func (t *Target) Release() { t.active.Add(-1) }

// Latency returns the EWMA latency in ms (0 = unknown).
func (t *Target) Latency() int64 { return t.latency.Load() }

// Fails returns consecutive failures.
func (t *Target) Fails() int { t.mu.Lock(); defer t.mu.Unlock(); return t.fails }

// Availability returns the fraction of successful checks (1 when unknown).
func (t *Target) Availability() float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.totalChecks == 0 {
		return 1
	}
	return float64(t.okChecks) / float64(t.totalChecks)
}

// HealthConfig parameterises the state machine.
type HealthConfig struct {
	Rise     int
	Fall     int
	Cooldown time.Duration
	// Passive indicates there is no active health-check loop; when Fall is
	// tripped, the target cools down until downUntil (default 30s) and then
	// automatically becomes eligible for retry instead of staying blackholed.
	Passive bool
}

// Report feeds a probe result. Returns true when the health state changed.
func (t *Target) Report(ok bool, latency time.Duration, cfg HealthConfig) bool {
	if cfg.Rise <= 0 {
		cfg.Rise = 2
	}
	if cfg.Fall <= 0 {
		cfg.Fall = 3
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.totalChecks++
	if t.totalChecks > 1000 { // sliding approximation
		t.totalChecks, t.okChecks = t.totalChecks/2, t.okChecks/2
	}
	before := t.healthy
	loss := int64(0)
	if ok {
		t.okChecks++
		t.succs++
		t.fails = 0
		t.downUntil = time.Time{}
		ms := latency.Milliseconds()
		if ms <= 0 {
			ms = 1
		}
		if old := t.latency.Load(); old == 0 {
			t.latency.Store(ms)
		} else {
			t.latency.Store((old*7 + ms*3) / 10)
		}
		if !t.healthy && (cfg.Passive || t.succs >= cfg.Rise) {
			t.healthy = true
		}
	} else {
		now := time.Now()
		loss = 10000
		t.fails++
		t.succs = 0
		t.lastFail = now
		t.lastFailSeq = failSeq.Add(1)
		if cfg.Passive {
			if t.fails >= cfg.Fall {
				t.healthy = false
				cd := cfg.Cooldown
				if cd <= 0 {
					cd = defaultPassiveCooldown
				}
				t.downUntil = now.Add(cd)
			}
		} else if t.healthy && t.fails >= cfg.Fall {
			t.healthy = false
			if cfg.Cooldown > 0 {
				t.cooldownUntil = now.Add(cfg.Cooldown)
			}
		}
	}
	t.lossX.Store((t.lossX.Load()*9 + loss) / 10)
	return before != t.healthy
}

// LossPct returns the EWMA loss percentage.
func (t *Target) LossPct() float64 { return float64(t.lossX.Load()) / 100 }

// Balancer selects targets.
type Balancer struct {
	Strategy      string
	HysteresisPct int
	Targets       []*Target

	mu      sync.Mutex
	rr      uint64
	current *Target // sticky choice for latency/score strategies
}

// New creates a balancer.
func New(strategy string, targets []*Target, hysteresisPct int) *Balancer {
	if strategy == "" {
		strategy = RoundRobin
	}
	if hysteresisPct <= 0 {
		hysteresisPct = 20
	}
	return &Balancer{Strategy: strategy, Targets: targets, HysteresisPct: hysteresisPct}
}

// candidates returns healthy primaries, else healthy backups. For failover
// the primary order is preserved.
func (b *Balancer) candidates() []*Target {
	var prim, backup []*Target
	for _, t := range b.Targets {
		if !t.Healthy() {
			continue
		}
		if t.Backup {
			backup = append(backup, t)
		} else {
			prim = append(prim, t)
		}
	}
	if len(prim) > 0 {
		return prim
	}
	return backup
}

// PickOrFallback chooses a healthy target via Pick, or if every target is
// currently unhealthy, falls back to the least-recently-failed target so a
// forwarding rule never permanently stalls.
func (b *Balancer) PickOrFallback(src string) *Target {
	if t := b.Pick(src); t != nil {
		return t
	}
	var best *Target
	var bestTime time.Time
	var bestSeq uint64
	for _, t := range b.Targets {
		lf, seq := t.lastFailure()
		if best == nil || lf.Before(bestTime) ||
			(lf.Equal(bestTime) && (seq < bestSeq || (seq == bestSeq && !t.Backup && best.Backup))) {
			best, bestTime, bestSeq = t, lf, seq
		}
	}
	return best
}

// Pick chooses a target for a connection from src (ip or ip:port). It
// returns nil when no healthy target exists.
func (b *Balancer) Pick(src string) *Target {
	c := b.candidates()
	if len(c) == 0 {
		return nil
	}
	if len(c) == 1 {
		return c[0]
	}
	switch b.Strategy {
	case RoundRobin:
		b.mu.Lock()
		b.rr++
		t := c[b.rr%uint64(len(c))]
		b.mu.Unlock()
		return t
	case WeightedRoundRobin:
		return b.smoothWRR(c)
	case Random:
		return c[rand.IntN(len(c))]
	case WeightedRandom, MostRemainTraffic, MostRemainBW, ResetCycle:
		// remaining traffic / bandwidth / reset-cycle are converted into weights by the panel
		return weightedRandom(c)
	case LeastConn:
		best := c[0]
		for _, t := range c[1:] {
			// compare active/weight without division
			if t.Active()*int64(best.Weight) < best.Active()*int64(t.Weight) {
				best = t
			}
		}
		return best
	case LowestLatency:
		return b.sticky(c, func(t *Target) float64 {
			l := float64(t.Latency())
			if l == 0 {
				l = 1e6
			}
			return l
		})
	case Score:
		return b.sticky(c, func(t *Target) float64 {
			l := float64(t.Latency())
			if l == 0 {
				l = 500
			}
			return l*(1+t.LossPct()/10) + float64(t.Active())*5 - float64(t.Weight)*10 + (1-t.Availability())*1000
		})
	case Failover:
		return c[0]
	case ConsistentHash, SourceHash:
		key := src
		if b.Strategy == SourceHash {
			if i := lastColon(src); i > 0 {
				key = src[:i]
			}
		}
		return rendezvous(c, key)
	}
	return c[0]
}

func lastColon(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == ':' {
			if i > 0 && s[i-1] == ']' {
				return i
			}
			return i
		}
	}
	return -1
}

func (b *Balancer) smoothWRR(c []*Target) *Target {
	b.mu.Lock()
	defer b.mu.Unlock()
	total := 0
	var best *Target
	for _, t := range c {
		t.mu.Lock()
		t.currentWeight += t.Weight
		total += t.Weight
		if best == nil || t.currentWeight > best.currentWeight {
			best = t
		}
		t.mu.Unlock()
	}
	best.mu.Lock()
	best.currentWeight -= total
	best.mu.Unlock()
	return best
}

func weightedRandom(c []*Target) *Target {
	total := 0
	for _, t := range c {
		total += t.Weight
	}
	n := rand.IntN(total)
	for _, t := range c {
		n -= t.Weight
		if n < 0 {
			return t
		}
	}
	return c[len(c)-1]
}

// sticky keeps the current target unless another is better by more than the
// hysteresis percentage (prevents flapping).
func (b *Balancer) sticky(c []*Target, cost func(*Target) float64) *Target {
	sorted := append([]*Target(nil), c...)
	sort.SliceStable(sorted, func(i, j int) bool { return cost(sorted[i]) < cost(sorted[j]) })
	best := sorted[0]
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.current != nil {
		for _, t := range c {
			if t == b.current {
				cur := cost(t)
				pct := float64(b.HysteresisPct) / 100
				margin := math.Abs(cur) * pct
				if margin < pct {
					margin = pct
				}
				if cost(best) >= cur-margin {
					return t
				}
				break
			}
		}
	}
	b.current = best
	return best
}

// rendezvous implements highest-random-weight hashing (stable under target
// set changes).
func rendezvous(c []*Target, key string) *Target {
	var best *Target
	var bestScore uint64
	for _, t := range c {
		h := fnv.New64a()
		h.Write([]byte(key))
		h.Write([]byte{0})
		h.Write([]byte(t.Addr))
		s := h.Sum64()
		for i := 1; i < t.Weight; i++ { // weight: take max of several draws
			h2 := fnv.New64a()
			h2.Write([]byte(key))
			h2.Write([]byte{byte(i)})
			h2.Write([]byte(t.Addr))
			if v := h2.Sum64(); v > s {
				s = v
			}
		}
		if best == nil || s > bestScore {
			best, bestScore = t, s
		}
	}
	return best
}
