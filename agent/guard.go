package agent

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

// Guard enforces access locally: expiry, pre-allocated traffic budgets and
// the offline grace policy. It works without the panel.
type Guard struct {
	mu          sync.Mutex
	access      agentproto.Access
	received    time.Time
	used        map[string]int64
	blocked     map[string]bool
	OnChange    func(blocked map[string]bool)
	LastContact func() time.Time
}

// NewGuard creates a guard.
func NewGuard() *Guard {
	return &Guard{used: map[string]int64{}, blocked: map[string]bool{}}
}

// SetAccess installs a new access state from the panel. Budgets are fresh
// allowances computed by the panel, so local consumption counters restart.
func (g *Guard) SetAccess(a agentproto.Access) {
	g.mu.Lock()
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
			g.used[it.ID] += it.Up + it.Down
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

// Evaluate recomputes the blocked set and notifies on change.
func (g *Guard) Evaluate(now time.Time) {
	g.mu.Lock()
	next := map[string]bool{}
	if g.access.Policy.Enforce {
		offline := g.offlineExpired(now)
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
