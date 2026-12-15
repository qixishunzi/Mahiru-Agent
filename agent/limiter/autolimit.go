package limiter

import (
	"math"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

// 自动限速: users who run too fast are slowed down for a while (rules from
// the panel, judged here every second on this server's traffic).

// autoUser is one user's rule state and active slowdown.
type autoUser struct {
	until time.Time // the slowdown ends; zero = none
	bps   int64     // the slowdown's speed (bits per second)
	rules []autoRule
}

type autoRule struct {
	since time.Time   // sustained: over the threshold since then
	over  bool        // the previous second was over the threshold
	hits  []time.Time // burst: when bursts began, within the window
}

// SetAuto installs the automatic speed-limit rules (user id -> rules).
// Users whose rules changed are judged afresh; a slowdown in progress ends
// when the user has no rules any more.
func (l *Limiter) SetAuto(rules map[string][]agentproto.AutoLimit) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.autoSt == nil {
		l.autoSt = map[string]*autoUser{}
	}
	old := l.auto
	l.auto = rules
	for uid, au := range l.autoSt {
		if len(rules[uid]) == 0 {
			delete(l.autoSt, uid)
			l.setUserRates(uid)
		} else if !sameRules(old[uid], rules[uid]) {
			au.rules = nil
		}
	}
}

func sameRules(a, b []agentproto.AutoLimit) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// setUserRates refreshes the speed of every limiter state of a user (its
// own and its per-node ones), under mu.
func (l *Limiter) setUserRates(uid string) {
	for key := range l.ustate {
		if userOf(key) == uid {
			l.setUserRate(key)
		}
	}
}

// AutoTick judges the rules on the traffic since the previous call (call it
// every second).
func (l *Limiter) AutoTick() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	elapsed := now.Sub(l.autoAt)
	first := l.autoAt.IsZero()
	l.autoAt = now
	// bytes per user (all of the user's states) since the previous tick
	type moved struct{ up, down int64 }
	bytes := map[string]*moved{}
	for key, st := range l.ustate {
		up, down := st.tickUp.Swap(0), st.tickDown.Swap(0)
		uid := userOf(key)
		if len(l.auto[uid]) == 0 {
			continue
		}
		m := bytes[uid]
		if m == nil {
			m = &moved{}
			bytes[uid] = m
		}
		m.up += up
		m.down += down
	}
	// slowdowns that are over
	for uid, au := range l.autoSt {
		if !au.until.IsZero() && !now.Before(au.until) {
			au.until, au.bps = time.Time{}, 0
			l.setUserRates(uid)
		}
	}
	defer l.sweepIdleLocked(now)
	if first || elapsed <= 0 {
		return
	}
	if l.autoSt == nil {
		l.autoSt = map[string]*autoUser{}
	}
	for uid, m := range bytes {
		rules := l.auto[uid]
		au := l.autoSt[uid]
		if au == nil {
			au = &autoUser{}
			l.autoSt[uid] = au
		}
		if len(au.rules) != len(rules) {
			au.rules = make([]autoRule, len(rules))
		}
		if !au.until.IsZero() {
			continue // slowed down: judged again once it is over
		}
		var rate int64
		if secs := elapsed.Seconds(); secs > 0 {
			r := float64(max(m.up, m.down)) * 8.0 / secs
			if r >= float64(math.MaxInt64) {
				rate = math.MaxInt64
			} else {
				rate = int64(r)
			}
		}
		var capBps int64
		var until time.Time
		for i, r := range rules {
			rs := &au.rules[i]
			over := r.ThresholdBps > 0 && rate >= r.ThresholdBps
			fire := false
			switch r.Trigger {
			case "burst":
				if over && !rs.over {
					rs.hits = append(rs.hits, now)
				}
				window := time.Duration(max(r.WindowSec, 1)) * time.Second
				kept := rs.hits[:0]
				for _, h := range rs.hits {
					if now.Sub(h) < window {
						kept = append(kept, h)
					}
				}
				rs.hits = kept
				fire = len(rs.hits) >= max(r.Count, 1)
			default: // sustained
				if !over {
					rs.since = time.Time{}
				} else {
					if rs.since.IsZero() {
						rs.since = now.Add(-elapsed) // over for the whole interval just measured
					}
					fire = now.Sub(rs.since) >= time.Duration(max(r.DurationSec, 1))*time.Second
				}
			}
			rs.over = over
			if fire && r.LimitBps > 0 {
				if capBps == 0 || r.LimitBps < capBps {
					capBps = r.LimitBps
				}
				if end := now.Add(time.Duration(max(r.LimitSec, 1)) * time.Second); end.After(until) {
					until = end
				}
			}
		}
		if capBps > 0 {
			au.until, au.bps = until, capBps
			au.rules = make([]autoRule, len(rules))
			l.setUserRates(uid)
		}
	}
}

// autoUntil is when a user's slowdown ends (zero = none), under mu.
func (l *Limiter) autoUntil(uid string) time.Time {
	if au := l.autoSt[uid]; au != nil && l.now().Before(au.until) {
		return au.until
	}
	return time.Time{}
}
