package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agent/xrayrt"
	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

func stubLookup(t *testing.T, answers map[string][]string) {
	old := lookupIP
	t.Cleanup(func() { lookupIP = old })
	lookupIP = func(_ context.Context, host string) ([]net.IPAddr, error) {
		ips, ok := answers[host]
		if !ok {
			return nil, errors.New("no answer")
		}
		var out []net.IPAddr
		for _, s := range ips {
			out = append(out, net.IPAddr{IP: net.ParseIP(s)})
		}
		return out, nil
	}
}

func TestDetectDNS(t *testing.T) {
	oldProbe := probeDoH
	oldDoH := orderedDirectDoH()
	t.Cleanup(func() {
		probeDoH = oldProbe
		dohMu.Lock()
		directDoH = oldDoH
		dohMu.Unlock()
	})
	probeDoH = func(_ context.Context, _ string) error { return nil }

	stubLookup(t, map[string][]string{"www.apple.com": {"17.253.144.10"}, "dns.google": {"8.8.8.8"}})
	if env := DetectDNS(time.Second); env.Status != agentproto.DNSNormal || len(env.SampleIPs) != 2 {
		t.Fatalf("normal: %+v", env)
	}
	stubLookup(t, map[string][]string{"www.apple.com": {"198.18.0.5"}, "dns.google": {"198.19.1.1"}})
	if env := DetectDNS(time.Second); env.Status != agentproto.DNSFakeIP {
		t.Fatalf("fake-ip: %+v", env)
	}
	stubLookup(t, map[string][]string{})
	if env := DetectDNS(time.Second); env.Status != agentproto.DNSUnreachable {
		t.Fatalf("unreachable: %+v", env)
	}
}

const autoCfg = `{"outbounds":[{"tag":"direct","protocol":"freedom"},
 {"tag":"v6","protocol":"freedom","settings":{"domainStrategy":"UseIPv6"}},
 {"tag":"block","protocol":"blackhole"}]}`

func TestDNSAutoRender(t *testing.T) {
	cc := agentproto.CoreConfig{Config: json.RawMessage(autoCfg), DNSAuto: true}
	render := func(cc agentproto.CoreConfig, status string) map[string]any {
		raw, err := RenderCore(cc, "/c", "", nil, status)
		if err != nil {
			t.Fatal(err)
		}
		if err := xrayrt.Validate(raw); err != nil {
			t.Fatalf("xray rejects %s: %v", raw, err)
		}
		var m map[string]any
		json.Unmarshal(raw, &m)
		return m
	}
	if m := render(cc, agentproto.DNSNormal); m["dns"] != nil {
		t.Fatal("a normal resolver must be left alone")
	}
	m := render(cc, agentproto.DNSFakeIP)
	dns := m["dns"].(map[string]any)
	if dns["queryStrategy"] != "UseIPv4" || len(dns["servers"].([]any)) != 3 {
		t.Fatalf("dns: %v", dns)
	}
	outs := m["outbounds"].([]any)
	if s := outs[0].(map[string]any)["streamSettings"].(map[string]any)["sockopt"].(map[string]any)["domainStrategy"]; s != "UseIPv4" {
		t.Fatalf("direct strategy %v", s)
	}
	if s := outs[1].(map[string]any)["settings"].(map[string]any)["domainStrategy"]; s != "UseIPv6" {
		t.Fatalf("an explicit strategy must stay, got %v", s)
	}
	if m := render(cc, agentproto.DNSUnreachable); m["dns"].(map[string]any)["queryStrategy"] != "UseIP" {
		t.Fatal("unreachable: public DNS")
	}
	cc.DNSAuto = false
	if m := render(cc, agentproto.DNSFakeIP); m["dns"] != nil {
		t.Fatal("system mode must not add dns")
	}
	cc = agentproto.CoreConfig{Config: json.RawMessage(`{"dns":{"servers":["1.1.1.1"]},"outbounds":[{"protocol":"freedom"}]}`), DNSAuto: true}
	if m := render(cc, agentproto.DNSFakeIP); len(m["dns"].(map[string]any)["servers"].([]any)) != 1 {
		t.Fatal("a configured dns section wins")
	}
}

func TestXrayAPIAndMetricsBuild(t *testing.T) {
	cfg := `{"api":{"tag":"api","listen":"127.0.0.1:0","services":["HandlerService","LoggerService","StatsService","RoutingService"]},
	 "metrics":{"tag":"metrics","listen":"127.0.0.1:0"},"stats":{},"outbounds":[{"protocol":"freedom"}]}`
	if err := xrayrt.Validate([]byte(cfg)); err != nil {
		t.Fatal(err)
	}
	// with balancers that probe, the panel adds ObservatoryService
	cfg = `{"api":{"tag":"api","listen":"127.0.0.1:0","services":["HandlerService","LoggerService","StatsService","RoutingService","ObservatoryService"]},
	 "observatory":{"subjectSelector":["direct"],"probeUrl":"https://www.google.com/generate_204"},
	 "stats":{},"outbounds":[{"protocol":"freedom","tag":"direct"}]}`
	if err := xrayrt.Validate([]byte(cfg)); err != nil {
		t.Fatal(err)
	}
}
