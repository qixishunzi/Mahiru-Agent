package limiter

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
	"golang.org/x/time/rate"
)

// Devices and connections on the other servers count against the user's
// totals; the same IP on two servers is one device.
func TestClusterDevicesAndConns(t *testing.T) {
	l := New()
	clock := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return clock }
	l.SetLimits(map[string]UserLimit{"usr1": {MaxConns: 4, MaxIPs: 2}}, nil)
	l.SetCluster(agentproto.ClusterLimits{TTLSec: 10, Users: map[string]agentproto.ClusterUser{
		"usr1": {RemoteIPs: []string{"198.51.100.1"}, RemoteConns: 2},
	}})
	ctx := context.Background()
	if _, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1")); err != nil {
		t.Fatalf("the device already online elsewhere is not a new one: %v", err)
	}
	if _, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.2")); err != nil {
		t.Fatalf("second device: %v", err)
	}
	// 2 here + 2 elsewhere = 4 connections
	if _, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1")); !errors.Is(err, ErrTooManyConns) {
		t.Fatalf("fifth connection across servers must be rejected, got %v", err)
	}
	l.SetCluster(agentproto.ClusterLimits{TTLSec: 10, Users: map[string]agentproto.ClusterUser{
		"usr1": {RemoteIPs: []string{"198.51.100.9"}},
	}})
	if _, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.3")); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("third device across servers must be rejected, got %v", err)
	}
	// the panel goes quiet: back to this server's own count
	clock = clock.Add(11 * time.Second)
	l.ExpireCluster()
	if _, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1")); err != nil {
		t.Fatalf("after the cluster state expired: %v", err)
	}
}

func limitOf(b *bucket) rate.Limit {
	if s := b.lim.Load(); s != nil {
		return s.lim.Limit()
	}
	return rate.Inf
}

// The speed buckets get this server's share of the user's total, and the
// full limit again when the share is gone.
func TestClusterSpeedShare(t *testing.T) {
	l := New()
	clock := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return clock }
	l.SetLimits(map[string]UserLimit{"usr1": {UpBps: 8_000_000, DownBps: 16_000_000}}, nil)
	if _, err := l.Admit(context.Background(), inbound("u.usr1.n1", "198.51.100.1")); err != nil {
		t.Fatal(err)
	}
	st := l.ustate["usr1"]
	if got := limitOf(&st.down); got != 2_000_000 {
		t.Fatalf("full limit: %v B/s", got)
	}
	l.SetCluster(agentproto.ClusterLimits{TTLSec: 10, Users: map[string]agentproto.ClusterUser{
		"usr1": {UpBps: 2_000_000, DownBps: 4_000_000},
	}})
	if up, down := limitOf(&st.up), limitOf(&st.down); up != 250_000 || down != 500_000 {
		t.Fatalf("share: up %v down %v B/s", up, down)
	}
	// a share above the limit never raises it
	l.SetCluster(agentproto.ClusterLimits{TTLSec: 10, Users: map[string]agentproto.ClusterUser{
		"usr1": {UpBps: 80_000_000},
	}})
	if up := limitOf(&st.up); up != 1_000_000 {
		t.Fatalf("share above the limit: %v B/s", up)
	}
	// a user dropped from the cluster state gets the full limit back
	l.SetCluster(agentproto.ClusterLimits{TTLSec: 10, Users: map[string]agentproto.ClusterUser{
		"usr1": {UpBps: 1_000_000},
	}})
	l.SetCluster(agentproto.ClusterLimits{TTLSec: 10})
	if up := limitOf(&st.up); up != 1_000_000 {
		t.Fatalf("dropped share: %v B/s", up)
	}
	// and so does one the panel stopped refreshing
	l.SetCluster(agentproto.ClusterLimits{TTLSec: 10, Users: map[string]agentproto.ClusterUser{
		"usr1": {UpBps: 1_000_000},
	}})
	clock = clock.Add(11 * time.Second)
	l.ExpireCluster()
	if up := limitOf(&st.up); up != 1_000_000 {
		t.Fatalf("expired share: %v B/s", up)
	}
}

// Usage lists users with limits who are online, with their devices,
// connections and bytes since the previous call.
func TestUsage(t *testing.T) {
	l := New()
	clock := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return clock }
	l.SetLimits(map[string]UserLimit{"usr1": {MaxIPs: 3}, "usr1/n2": {UpBps: 1_000_000}}, nil)
	ctx := context.Background()
	a, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.2")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Admit(ctx, inbound("u.usr2.n1", "203.0.113.1")); err != nil { // no limits
		t.Fatal(err)
	}
	if err := a.Downlink(1500); err != nil {
		t.Fatal(err)
	}
	if err := a.Uplink(200); err != nil {
		t.Fatal(err)
	}
	u := l.Usage()
	got, ok := u.Users["usr1"]
	if !ok || len(u.Users) != 1 {
		t.Fatalf("users: %v", u.Users)
	}
	slices.Sort(got.IPs)
	if got.Conns != 2 || got.Up != 200 || got.Down != 1500 || !slices.Equal(got.IPs, []string{"198.51.100.1", "198.51.100.2"}) || got.Limit.MaxIPs != 3 {
		t.Fatalf("usage: %+v", got)
	}
	clock = clock.Add(3 * time.Second)
	u = l.Usage()
	if u.IntervalMs != 3000 || u.Users["usr1"].Down != 0 {
		t.Fatalf("second report: %+v", u)
	}
}
