package agent

import (
	"strings"
	"testing"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

func TestBuildNftForwardScriptValidationAndSyntax(t *testing.T) {
	// 1. Reject injection attempts, domain names, invalid ports, and overflowing PortCount
	bad := []agentproto.ForwardRule{
		{ID: "p0", Listen: ":0", Targets: []agentproto.ForwardTarget{{Address: "10.0.0.1:80"}}},
		{ID: "pmax", Listen: ":70000", Targets: []agentproto.ForwardTarget{{Address: "10.0.0.1:80"}}},
		{ID: "neg", Listen: ":8080", PortCount: -1, Targets: []agentproto.ForwardTarget{{Address: "10.0.0.1:80"}}},
		{ID: "overflow", Listen: ":65530", PortCount: 10, Targets: []agentproto.ForwardTarget{{Address: "10.0.0.1:80"}}},
		{ID: "toverflow", Listen: ":1000", PortCount: 10, Targets: []agentproto.ForwardTarget{{Address: "10.0.0.1:65530"}}},
		{ID: "dns", Listen: ":8080", Targets: []agentproto.ForwardTarget{{Address: "example.com:80"}}},
		{ID: "inj1", Listen: ":8080", Targets: []agentproto.ForwardTarget{{Address: "10.0.0.1; flush ruleset:80"}}},
		{ID: "inj2", Listen: "0.0.0.0; drop:8080", Targets: []agentproto.ForwardTarget{{Address: "10.0.0.1:80"}}},
		{ID: "zone", Listen: ":8080", Targets: []agentproto.ForwardTarget{{Address: "[fe80::1%eth0]:80"}}},
		{ID: "tport", Listen: ":8080", Targets: []agentproto.ForwardTarget{{Address: "10.0.0.1:99999"}}},
		{ID: "aclbad", Listen: ":8080", Targets: []agentproto.ForwardTarget{{Address: "10.0.0.1:80"}},
			ACL: agentproto.ForwardACL{Allow: []string{"10.0.0.1; drop"}}},
	}
	for _, r := range bad {
		if s, err := buildNftForwardScript([]agentproto.ForwardRule{r}); err == nil {
			t.Errorf("rule %s accepted unexpectedly:\n%s", r.ID, s)
		}
	}

	// 2. Dual-stack targets keep their own family ports, IPv6 multi-target brackets [ip]:port,
	// PortCount > 1 uses port range, and ACL emits saddr allow/deny drops.
	rules := []agentproto.ForwardRule{
		{
			ID:       "dual",
			Protocol: "both",
			Listen:   ":443",
			Targets: []agentproto.ForwardTarget{
				{Address: "10.0.0.1:8443"},
				{Address: "[2001:db8::1]:9443"},
				{Address: "[2001:db8::2]:9444"},
			},
			ACL: agentproto.ForwardACL{
				Allow: []string{"192.0.2.0/24", "2001:db8:abcd::/48"},
				Deny:  []string{"192.0.2.99", "2001:db8:abcd::dead"},
			},
		},
		{
			ID:        "range",
			Protocol:  "udp",
			Listen:    ":10000",
			PortCount: 10,
			Targets: []agentproto.ForwardTarget{
				{Address: "10.0.0.9:20000"},
			},
		},
	}
	ip4, ip6, err := buildNftForwardScripts(rules)
	if err != nil {
		t.Fatalf("buildNftForwardScripts failed: %v", err)
	}
	for _, want4 := range []string{
		"tcp dport 443 ip saddr { 192.0.2.99/32 } drop",
		"tcp dport 443 ip saddr != { 192.0.2.0/24 } drop",
		"tcp dport 443 dnat ip to 10.0.0.1:8443",
		"ip daddr 10.0.0.1 tcp dport 8443 masquerade",
		"udp dport 10000-10009 dnat ip to 10.0.0.9:20000-20009",
		"ip daddr 10.0.0.9 udp dport 20000-20009 masquerade",
	} {
		if !strings.Contains(ip4, want4) {
			t.Errorf("ip4 script missing %q:\n%s", want4, ip4)
		}
	}
	if strings.Contains(ip4, "9443") {
		t.Errorf("ip4 script clobbered by IPv6 target port:\n%s", ip4)
	}
	for _, want6 := range []string{
		"tcp dport 443 ip6 saddr { 2001:db8:abcd::dead/128 } drop",
		"tcp dport 443 ip6 saddr != { 2001:db8:abcd::/48 } drop",
		"tcp dport 443 dnat ip6 to numgen inc mod 2 map { 0 : [2001:db8::1]:9443, 1 : [2001:db8::2]:9444 }",
		"ip6 daddr 2001:db8::1 tcp dport 9443 masquerade",
		"ip6 daddr 2001:db8::2 tcp dport 9444 masquerade",
	} {
		if !strings.Contains(ip6, want6) {
			t.Errorf("ip6 script missing %q:\n%s", want6, ip6)
		}
	}
}

func TestWireGuardRouteValidationAndLinkParsing(t *testing.T) {
	// Reject /0 and /1 split-default routes in main table (Table == "" or "0")
	for _, hijack := range []string{"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "::/0", "::/1", "8000::/1"} {
		_, err := planWireGuardInterfaces([]agentproto.WGInterface{{
			Name:      "mh0",
			Addresses: []string{"10.231.0.1/30"},
			Peers:     []agentproto.WGPeer{{PublicKey: "k", AllowedIPs: []string{hijack}}},
		}})
		if err == nil {
			t.Errorf("main-table hijack prefix %s was not rejected", hijack)
		}
	}
	// Allowed when Table == "off" or a dedicated routing table
	for _, tbl := range []string{"off", "51820"} {
		if _, err := planWireGuardInterfaces([]agentproto.WGInterface{{
			Name:      "mh0",
			Table:     tbl,
			Addresses: []string{"10.231.0.1/30"},
			Peers:     []agentproto.WGPeer{{PublicKey: "k", AllowedIPs: []string{"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "::/0"}}},
		}}); err != nil {
			t.Errorf("table=%q rejected valid peer AllowedIPs: %v", tbl, err)
		}
	}
	// Normal /32 and /24 routes in main table pass
	plans, err := planWireGuardInterfaces([]agentproto.WGInterface{{
		Name:      "mhlink1",
		Addresses: []string{"10.231.0.1/30"},
		Peers:     []agentproto.WGPeer{{PublicKey: "k", AllowedIPs: []string{"10.231.0.2/32", "fd00::2/128"}}},
	}})
	if err != nil || len(plans) != 1 || len(plans[0].routes) != 2 || !plans[0].manageRoutes {
		t.Fatalf("unexpected plan: %+v, err=%v", plans, err)
	}

	// Strip @... suffix from ip -o link show output
	ipOut := "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n2: eth0@if3: <BROADCAST,MULTICAST,UP>\n5: mh0@NONE: <POINTOPOINT,NOARP,UP>\n6: mhlink2@if9: <POINTOPOINT,NOARP,UP>\n7: mh3: <POINTOPOINT>\n"
	got := parseManagedLinks(ipOut)
	if strings.Join(got, ",") != "mh0,mhlink2,mh3" {
		t.Fatalf("parseManagedLinks = %v", got)
	}
}
