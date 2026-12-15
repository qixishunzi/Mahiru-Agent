package agent

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

const defaultOfflineBudgetDelay = 60 * time.Second

// Guard enforces access locally: expiry, remaining traffic budgets and the
// offline grace / offline budget policy. It works without the panel.
type Guard struct {
	mu                 sync.Mutex
	access             agentproto.Access
	version            int64
	received           time.Time
	used               map[string]int64
	unacked            map[string]int64
	blocked            map[string]bool
	OnChange           func(blocked map[string]bool)
	LastContact        func() time.Time
	Connected          func() bool
	OfflineBudgetDelay time.Duration
}

// NewGuard creates a guard.
func NewGuard() *Guard {
	return &Guard{used: map[string]int64{}, unacked: map[string]int64{}, blocked: map[string]bool{}}
}

// SetAccess installs a new access state from the panel. Budgets are fresh
// allowances computed by the panel, so local consumption counters restart.
// Stale versions (lower than a previously seen positive Version) are ignored.
func (g *Guard) SetAccess(a agentproto.Access) {
	g.mu.Lock()
	if a.Version > 0 && g.version > 0 && a.Version < g.version {
		g.mu.Unlock()
		return
	}
	if a.Version > 0 {
		g.version = a.Version
	}
	g.access = a
	g.received = time.Now()
	g.used = map[string]int64{}
	g.mu.Unlock()
	g.Evaluate(time.Now())
}

// Access returns the current access state.
func (g *Guard) Access() agentproto.Access {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.access
}

// Account adds identity traffic deltas.
func (g *Guard) Account(items []agentproto.TrafficItem) {
	g.mu.Lock()
	for _, it := range items {
		if it.Kind == agentproto.ItemIdentity {
			delta := it.Up + it.Down
			g.used[it.ID] += delta
			g.unacked[it.ID] += delta
		}
	}
	g.mu.Unlock()
	g.Evaluate(time.Now())
}

// Acked credits traffic bytes acknowledged by the panel so only unacknowledged
// traffic counts against Policy.OfflineBudgetBytes while offline.
func (g *Guard) Acked(bytes map[string]int64) {
	if len(bytes) == 0 {
		return
	}
	g.mu.Lock()
	for id, n := range bytes {
		if n <= 0 {
			continue
		}
		if g.unacked[id] <= n {
			delete(g.unacked, id)
		} else {
			g.unacked[id] -= n
		}
	}
	g.mu.Unlock()
	g.Evaluate(time.Now())
}

// Blocked returns the blocked identities.
func (g *Guard) Blocked() map[string]bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]bool, len(g.blocked))
	for k := range g.blocked {
		out[k] = true
	}
	return out
}

// OfflineMode reports whether the offline grace period has elapsed.
func (g *Guard) OfflineMode(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.offlineExpired(now)
}

func (g *Guard) offlineExpired(now time.Time) bool {
	grace := time.Duration(g.access.Policy.OfflineGraceSec) * time.Second
	if grace <= 0 || g.LastContact == nil {
		return false
	}
	last := g.LastContact()
	if last.IsZero() {
		last = g.received
	}
	if last.IsZero() {
		return false
	}
	d := now.Sub(last)
	if d < 0 {
		return false
	}
	return d > grace
}

// OfflineBudgetActive reports whether the agent has been disconnected from the
// panel long enough to enforce Policy.OfflineBudgetBytes.
func (g *Guard) OfflineBudgetActive(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.offlineBudgetActiveLocked(now)
}

func (g *Guard) offlineBudgetActiveLocked(now time.Time) bool {
	if g.Connected == nil || g.Connected() {
		return false
	}
	delay := g.OfflineBudgetDelay
	if delay <= 0 {
		delay = defaultOfflineBudgetDelay
	}
	var last time.Time
	if g.LastContact != nil {
		last = g.LastContact()
	}
	if last.IsZero() {
		last = g.received
	}
	if last.IsZero() {
		return false
	}
	d := now.Sub(last)
	return d >= delay
}

// Evaluate recomputes the blocked set and notifies on change.
func (g *Guard) Evaluate(now time.Time) {
	g.mu.Lock()
	next := map[string]bool{}
	if g.access.Policy.Enforce {
		offline := g.offlineExpired(now)
		offlineBudget := g.access.Policy.OfflineBudgetBytes > 0 && g.offlineBudgetActiveLocked(now)
		for _, id := range g.access.Identities {
			switch {
			case offline:
				// offline authorisation period exceeded: fail closed for users
				if strings.HasPrefix(id.Identity, "u.") {
					next[id.Identity] = true
				}
			case id.ExpireAt != nil && !now.Before(*id.ExpireAt):
				next[id.Identity] = true
			case id.BudgetBytes >= 0 && g.used[id.Identity] >= id.BudgetBytes:
				next[id.Identity] = true
			case offlineBudget && id.BudgetBytes >= 0 && g.unacked[id.Identity] >= g.access.Policy.OfflineBudgetBytes:
				next[id.Identity] = true
			}
		}
	}
	changed := len(next) != len(g.blocked)
	if !changed {
		for k := range next {
			if !g.blocked[k] {
				changed = true
				break
			}
		}
	}
	g.blocked = next
	cb := g.OnChange
	g.mu.Unlock()
	if changed && cb != nil {
		cp := make(map[string]bool, len(next))
		for k := range next {
			cp[k] = true
		}
		cb(cp)
	}
}

// BlockedList returns the sorted blocked identities (for logs).
func BlockedList(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
