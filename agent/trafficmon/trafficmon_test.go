package trafficmon

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func dest(ctx context.Context, target, route net.Destination) context.Context {
	ob := &session.Outbound{OriginalTarget: target, Target: target, RouteTarget: route}
	return session.ContextWithOutbounds(ctx, []*session.Outbound{ob})
}

func TestTargetPrefersSniffedDomain(t *testing.T) {
	ip := net.TCPDestination(net.ParseAddress("142.250.1.1"), 443)
	sniffed := net.TCPDestination(net.DomainAddress("www.google.com"), 443)
	if h, p, n := Target(dest(context.Background(), ip, sniffed)); h != "www.google.com" || p != 443 || n != "tcp" {
		t.Fatalf("route target: %s %d %s", h, p, n)
	}
	if h, _, _ := Target(dest(context.Background(), ip, net.Destination{})); h != "142.250.1.1" {
		t.Fatalf("no sniff: %s", h)
	}
	if h, _, _ := Target(context.Background()); h != "" {
		t.Fatalf("no outbound: %q", h)
	}
}

func TestRecorderCapFoldsIntoOther(t *testing.T) {
	r := New(2)
	for i, host := range []string{"a.example", "b.example", "c.example", "d.example"} {
		ctx := dest(context.Background(), net.TCPDestination(net.DomainAddress(host), 443), net.Destination{})
		r.Record(ctx, "u.usr1.nod1", int64(10*(i+1)), 100)
	}
	got := map[string]int64{}
	for _, it := range r.Take() {
		got[it.Host] += it.Up
	}
	if len(got) != 3 || got["a.example"] != 10 || got["b.example"] != 20 || got[Other] != 70 {
		t.Fatalf("cap: %v", got)
	}
}
