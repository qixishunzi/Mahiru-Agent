package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

func TestGuardExpiryBudgetAndOfflineGrace(t *testing.T) {
	g := NewGuard()
	var last time.Time
	g.LastContact = func() time.Time { return last }
	changes := 0
	g.OnChange = func(map[string]bool) { changes++ }
	past := time.Now().Add(-time.Minute)
	g.SetAccess(agentproto.Access{Policy: agentproto.AccessPolicy{Enforce: true, OfflineGraceSec: 3600}, Identities: []agentproto.Identity{
		{Identity: "u.a.n", BudgetBytes: 1000},
		{Identity: "u.b.n", BudgetBytes: -1, ExpireAt: &past},
		{Identity: "u.c.n", BudgetBytes: -1},
		{Identity: "l.link", BudgetBytes: -1},
	}})
	if b := g.Blocked(); !b["u.b.n"] || b["u.a.n"] || b["u.c.n"] {
		t.Fatalf("expired identity must be blocked only: %v", b)
	}
	g.Account([]agentproto.TrafficItem{{Kind: agentproto.ItemIdentity, ID: "u.a.n", Up: 600, Down: 300}})
	if g.Blocked()["u.a.n"] {
		t.Fatal("budget not yet exhausted")
	}
	g.Account([]agentproto.TrafficItem{{Kind: agentproto.ItemIdentity, ID: "u.a.n", Up: 100}})
	if !g.Blocked()["u.a.n"] {
		t.Fatal("budget exhausted identity must be blocked")
	}
	// offline beyond the grace period: users fail closed, internal links keep working
	last = time.Now().Add(-2 * time.Hour)
	g.Evaluate(time.Now())
	b := g.Blocked()
	if !b["u.c.n"] || b["l.link"] {
		t.Fatalf("offline grace handling wrong: %v", b)
	}
	// panel reachable again with fresh budgets: everything active is unblocked
	last = time.Now()
	g.SetAccess(agentproto.Access{Policy: agentproto.AccessPolicy{Enforce: true, OfflineGraceSec: 3600}, Identities: []agentproto.Identity{
		{Identity: "u.a.n", BudgetBytes: 5000}, {Identity: "u.c.n", BudgetBytes: -1}}})
	if len(g.Blocked()) != 0 {
		t.Fatalf("fresh access must unblock: %v", g.Blocked())
	}
	if changes < 3 {
		t.Fatalf("expected change notifications, got %d", changes)
	}
}

func TestRenderCoreRemovesBlockedIdentities(t *testing.T) {
	xray := `{"inbounds":[{"tag":"in","settings":{"clients":[{"id":"1","email":"u.a.n"},{"id":"2","email":"u.b.n"}]},
	  "streamSettings":{"tlsSettings":{"certificates":[{"certificateFile":"{{MAHIRU_CERT_DIR}}/c/fullchain.pem"}]}}}],
	  "routing":{"rules":[{"user":["u.a.n"],"outboundTag":"special"},{"user":["u.a.n","u.b.n"],"outboundTag":"x"},{"domain":["domain:a.com"],"outboundTag":"y"}]}}`
	out, err := RenderCore(agentproto.CoreConfig{Config: json.RawMessage(xray)}, "/var/lib/m/certs", "/var/lib/m", map[string]bool{"u.a.n": true}, "")
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	var cfg map[string]any
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	clients := cfg["inbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)["clients"].([]any)
	if len(clients) != 1 || clients[0].(map[string]any)["email"] != "u.b.n" {
		t.Fatalf("blocked identity must be removed from inbound clients: %v", clients)
	}
	// Routing rules must remain untouched so blocking a user preserves the Xray
	// skeleton hash and applies via hot syncUsers without restarting Xray.
	rules := cfg["routing"].(map[string]any)["rules"].([]any)
	if len(rules) != 3 {
		t.Fatalf("routing rules must not be mutated when filtering blocked users: %v", rules)
	}
	if !strings.Contains(s, "/var/lib/m/certs/c/fullchain.pem") {
		t.Fatal("certificate placeholder not substituted")
	}
	if !strings.Contains(s, "xray-error.log") {
		t.Fatal("xray error log must go to a file in the data dir")
	}
}

func TestGuardOfflineBudgetAppliesOnlyWhenOffline(t *testing.T) {
	g := NewGuard()
	connected := true
	last := time.Now()
	g.Connected = func() bool { return connected }
	g.LastContact = func() time.Time { return last }
	g.OfflineBudgetDelay = 30 * time.Second

	g.SetAccess(agentproto.Access{
		Policy: agentproto.AccessPolicy{
			Enforce:            true,
			OfflineGraceSec:    3600,
			OfflineBudgetBytes: 1000,
		},
		Identities: []agentproto.Identity{
			{Identity: "u.a.n", BudgetBytes: 10000},
			{Identity: "u.admin.n", BudgetBytes: -1},
		},
	})

	// Online: downloading 3000 bytes (> 1000 OfflineBudgetBytes, < 10000 BudgetBytes) must NOT block.
	g.Account([]agentproto.TrafficItem{{Kind: agentproto.ItemIdentity, ID: "u.a.n", Down: 3000}})
	if g.Blocked()["u.a.n"] {
		t.Fatal("online user was falsely blocked by OfflineBudgetBytes")
	}

	// Brief disconnect (< 30s delay): still does NOT trigger offline budget cutoff.
	connected = false
	last = time.Now().Add(-10 * time.Second)
	g.Evaluate(time.Now())
	if g.Blocked()["u.a.n"] {
		t.Fatal("brief disconnect falsely triggered OfflineBudgetBytes")
	}

	// Panel acknowledges earlier 3000 bytes, then agent stays offline past delay and spends 1000 unacked bytes.
	g.Acked(map[string]int64{"u.a.n": 3000})
	last = time.Now().Add(-60 * time.Second)
	g.Evaluate(time.Now())
	if g.Blocked()["u.a.n"] {
		t.Fatal("acked bytes must not count toward OfflineBudgetBytes")
	}
	g.Account([]agentproto.TrafficItem{
		{Kind: agentproto.ItemIdentity, ID: "u.a.n", Down: 1000},
		{Kind: agentproto.ItemIdentity, ID: "u.admin.n", Down: 5000},
	})
	if !g.Blocked()["u.a.n"] {
		t.Fatal("limited user exceeding OfflineBudgetBytes while offline must be blocked")
	}
	if g.Blocked()["u.admin.n"] {
		t.Fatal("unlimited identity must not be blocked by OfflineBudgetBytes")
	}

	// Reconnected: immediately unblocks.
	connected = true
	last = time.Now()
	g.Evaluate(time.Now())
	if g.Blocked()["u.a.n"] {
		t.Fatal("reconnected user must unblock")
	}
}
