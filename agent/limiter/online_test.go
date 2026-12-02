package limiter

import (
	"context"
	"testing"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

// Every identified user (not only those with limits) is reported online
// with their IPs, connections and speed since the previous report.
func TestOnlineUsers(t *testing.T) {
	l := New()
	clock := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return clock }
	ctx := context.Background()
	if got := l.OnlineUsers(); len(got) != 0 {
		t.Fatalf("nobody online yet: %v", got)
	}
	s1, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.2"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Admit(ctx, inbound("u.usr1.n2", "198.51.100.1")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Admit(ctx, inbound("u.usr1.n1", "198.51.100.2")); err != nil {
		t.Fatal(err)
	}
	c := s1.(*conn)
	for i := 0; i < 10; i++ {
		_ = c.Downlink(1000)
	}
	_ = c.Uplink(500)
	clock = clock.Add(2 * time.Second)
	got := l.OnlineUsers()
	want := agentproto.OnlineUser{IPs: []string{"198.51.100.1", "198.51.100.2"}, Conns: 3, UpBps: 250, DownBps: 5000}
	if u := got["usr1"]; u.Conns != want.Conns || len(u.IPs) != 2 || u.IPs[0] != want.IPs[0] || u.UpBps != want.UpBps || u.DownBps != want.DownBps {
		t.Fatalf("got %+v, want %+v", u, want)
	}
	clock = clock.Add(2 * time.Second)
	if u := l.OnlineUsers()["usr1"]; u.Conns != 3 || u.DownBps != 0 {
		t.Fatalf("still connected, idle: %+v", u)
	}
	if n := got["usr1"].Nodes; n["n1"] != 2 || n["n2"] != 1 || len(n) != 2 {
		t.Fatalf("connections per node: %v", n)
	}
	c.Close()
	if n := l.OnlineUsers()["usr1"].Nodes; n["n1"] != 1 || n["n2"] != 1 {
		t.Fatalf("after a close: %v", n)
	}
}
