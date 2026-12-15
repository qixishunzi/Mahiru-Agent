package engine

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

// echoServer replies with prefix + data.
func echoServer(t *testing.T, prefix string) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					io.WriteString(c, prefix+line)
				}
			}(c)
		}
	}()
	return ln.Addr().String(), &hits
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

func roundTrip(t *testing.T, addr, msg string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(c, msg+"\n")
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return ""
	}
	return strings.TrimSpace(line)
}

func TestTCPForwardAndCounters(t *testing.T) {
	target, _ := echoServer(t, "A:")
	port := freePort(t)
	e := New()
	defer e.Close()
	rule := agentproto.ForwardRule{ID: "r1", Protocol: "tcp", Listen: "127.0.0.1:" + strconv.Itoa(port),
		Targets: []agentproto.ForwardTarget{{Address: target}}, Strategy: "round_robin"}
	if err := e.Apply([]agentproto.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	if got := roundTrip(t, rule.Listen, "hello"); got != "A:hello" {
		t.Fatalf("got %q", got)
	}
	time.Sleep(50 * time.Millisecond)
	items := e.Collect()
	if len(items) != 1 || items[0].Up != 6 || items[0].Down != 8 || items[0].Conns != 1 {
		t.Fatalf("bad counters %+v", items)
	}
	if again := e.Collect(); len(again) != 0 {
		t.Fatalf("counters must reset after collect: %+v", again)
	}
}

func TestRoundRobinAndPassiveFailover(t *testing.T) {
	a, ha := echoServer(t, "A:")
	b, hb := echoServer(t, "B:")
	dead := "127.0.0.1:" + strconv.Itoa(freePort(t))
	port := freePort(t)
	e := New()
	defer e.Close()
	rule := agentproto.ForwardRule{ID: "r", Protocol: "tcp", Listen: "127.0.0.1:" + strconv.Itoa(port), Strategy: "round_robin",
		Targets: []agentproto.ForwardTarget{{Address: a}, {Address: b}, {Address: dead}}, ConnectTimeoutMs: 500,
		HealthCheck: agentproto.HealthCheckSpec{Fall: 1}}
	if err := e.Apply([]agentproto.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 9; i++ {
		if got := roundTrip(t, rule.Listen, "x"); got != "A:x" && got != "B:x" {
			t.Fatalf("connection %d failed: %q (dead target must be retried on another)", i, got)
		}
	}
	if ha.Load() < 3 || hb.Load() < 3 {
		t.Fatalf("uneven distribution a=%d b=%d", ha.Load(), hb.Load())
	}
}

func TestActiveHealthCheckRemovesDeadTarget(t *testing.T) {
	a, _ := echoServer(t, "A:")
	dead := "127.0.0.1:" + strconv.Itoa(freePort(t))
	port := freePort(t)
	e := New()
	defer e.Close()
	var reports atomic.Int64
	e.OnHealth = func(r []agentproto.HealthResult) { reports.Add(int64(len(r))) }
	rule := agentproto.ForwardRule{ID: "hc", Protocol: "tcp", Listen: "127.0.0.1:" + strconv.Itoa(port), Strategy: "failover",
		Targets:     []agentproto.ForwardTarget{{Address: dead}, {Address: a}},
		HealthCheck: agentproto.HealthCheckSpec{Enabled: true, Kind: "tcp", IntervalSec: 2, TimeoutMs: 300, Fall: 1, Rise: 1}}
	if err := e.Apply([]agentproto.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	st := e.Status()
	if len(st) != 1 || st[0].Targets[0].Healthy || !st[0].Targets[1].Healthy {
		t.Fatalf("health state wrong: %+v", st)
	}
	if got := roundTrip(t, rule.Listen, "y"); got != "A:y" {
		t.Fatalf("got %q", got)
	}
	if reports.Load() == 0 {
		t.Fatal("health results not reported")
	}
}

func TestACLAndConnLimit(t *testing.T) {
	a, _ := echoServer(t, "A:")
	port := freePort(t)
	e := New()
	defer e.Close()
	rule := agentproto.ForwardRule{ID: "acl", Protocol: "tcp", Listen: "127.0.0.1:" + strconv.Itoa(port),
		Targets: []agentproto.ForwardTarget{{Address: a}}, ACL: agentproto.ForwardACL{Deny: []string{"127.0.0.0/8"}}}
	if err := e.Apply([]agentproto.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	if got := roundTrip(t, rule.Listen, "z"); got != "" {
		t.Fatalf("denied source got through: %q", got)
	}
	rule.ACL = agentproto.ForwardACL{}
	rule.ConnLimit = 1
	if err := e.Apply([]agentproto.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	c1, _ := net.Dial("tcp", rule.Listen)
	defer c1.Close()
	io.WriteString(c1, "keep\n")
	bufio.NewReader(c1).ReadString('\n')
	if got := roundTrip(t, rule.Listen, "second"); got != "" {
		t.Fatalf("connection limit not enforced: %q", got)
	}
}

func TestApplyRollbackOnPortConflict(t *testing.T) {
	a, _ := echoServer(t, "A:")
	p1 := freePort(t)
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	e := New()
	defer e.Close()
	good := agentproto.ForwardRule{ID: "good", Protocol: "tcp", Listen: "127.0.0.1:" + strconv.Itoa(p1), Targets: []agentproto.ForwardTarget{{Address: a}}}
	if err := e.Apply([]agentproto.ForwardRule{good}); err != nil {
		t.Fatal(err)
	}
	changed := good
	changed.Strategy = "random"
	bad := agentproto.ForwardRule{ID: "bad", Protocol: "tcp", Listen: busy.Addr().String(), Targets: []agentproto.ForwardTarget{{Address: a}}}
	if err := e.Apply([]agentproto.ForwardRule{changed, bad}); err == nil {
		t.Fatal("expected apply error on busy port")
	}
	if got := roundTrip(t, good.Listen, "still"); got != "A:still" {
		t.Fatalf("previous rule must be restored, got %q", got)
	}
	if st := e.Status(); len(st) != 1 || st[0].ID != "good" {
		t.Fatalf("unexpected rules after rollback: %+v", st)
	}
}

func TestValidateDetectsDuplicates(t *testing.T) {
	r := agentproto.ForwardRule{ID: "a", Protocol: "both", Listen: ":20000", PortCount: 3, Targets: []agentproto.ForwardTarget{{Address: "1.1.1.1:1"}}}
	r2 := agentproto.ForwardRule{ID: "b", Protocol: "udp", Listen: ":20002", Targets: []agentproto.ForwardTarget{{Address: "1.1.1.1:1"}}}
	if err := Validate([]agentproto.ForwardRule{r, r2}); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("expected conflict, got %v", err)
	}
}

func TestUDPForward(t *testing.T) {
	up, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		b := make([]byte, 1500)
		for {
			n, a, err := up.ReadFromUDP(b)
			if err != nil {
				return
			}
			up.WriteToUDP(append([]byte("U:"), b[:n]...), a)
		}
	}()
	port := freePort(t)
	e := New()
	defer e.Close()
	rule := agentproto.ForwardRule{ID: "u", Protocol: "udp", Listen: "127.0.0.1:" + strconv.Itoa(port), Targets: []agentproto.ForwardTarget{{Address: up.LocalAddr().String()}}}
	if err := e.Apply([]agentproto.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", rule.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write([]byte("ping"))
	b := make([]byte, 100)
	n, err := c.Read(b)
	if err != nil || string(b[:n]) != "U:ping" {
		t.Fatalf("udp forward failed: %q %v", b[:n], err)
	}
	time.Sleep(20 * time.Millisecond)
	items := e.Collect()
	if len(items) != 1 || items[0].Up != 4 || items[0].Down != 6 {
		t.Fatalf("udp counters %+v", items)
	}
}

func TestUDPDownlinkQuotaAndReplacedRuleCounterHarvest(t *testing.T) {
	up, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		b := make([]byte, 1500)
		for {
			n, a, err := up.ReadFromUDP(b)
			if err != nil {
				return
			}
			// Reply with 200 bytes for a 4-byte ping so downlink exhausts quota
			_, _ = up.WriteToUDP(bytes.Repeat([]byte("D"), 200+n-n), a)
		}
	}()
	port := freePort(t)
	e := New()
	defer e.Close()
	rule := agentproto.ForwardRule{
		ID:         "uq",
		Protocol:   "udp",
		Listen:     "127.0.0.1:" + strconv.Itoa(port),
		Targets:    []agentproto.ForwardTarget{{Address: up.LocalAddr().String()}},
		QuotaBytes: 150,
	}
	if err := e.Apply([]agentproto.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", rule.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	_, _ = c.Write([]byte("ping"))
	b := make([]byte, 512)
	n, err := c.Read(b)
	if err != nil || n != 200 {
		t.Fatalf("first udp packet: n=%d err=%v", n, err)
	}
	time.Sleep(30 * time.Millisecond)

	// Quota (150) was exhausted by 4 up + 200 down = 204 bytes -> second packet must be dropped!
	_ = c.SetDeadline(time.Now().Add(200 * time.Millisecond))
	_, _ = c.Write([]byte("ping"))
	if _, err := c.Read(b); err == nil {
		t.Fatal("UDP session kept forwarding after downlink exhausted QuotaBytes")
	}

	// Replace/remove all rules BEFORE calling Collect(): counters must still be harvested!
	if err := e.Apply(nil); err != nil {
		t.Fatal(err)
	}
	items := e.Collect()
	if len(items) != 1 || items[0].ID != "uq" || items[0].Up < 4 || items[0].Down < 200 {
		t.Fatalf("counters lost when rule was removed before Collect: %+v", items)
	}
}

func TestProxyProtocolHeaders(t *testing.T) {
	src := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1234}
	dst := &net.TCPAddr{IP: net.ParseIP("198.51.100.2"), Port: 443}
	var b bytes.Buffer
	writeProxyHeader(&b, 1, src, dst)
	if b.String() != "PROXY TCP4 192.0.2.1 198.51.100.2 1234 443\r\n" {
		t.Fatalf("v1 header %q", b.String())
	}
	b.Reset()
	writeProxyHeader(&b, 2, src, dst)
	h := b.Bytes()
	if !bytes.Equal(h[:12], proxyV2Sig) || h[12] != 0x21 || h[13] != 0x11 || len(h) != 16+12 {
		t.Fatalf("v2 header %x", h)
	}
}

func TestRateLimit(t *testing.T) {
	// 1 Mbit/s with burst 64KiB: 192KiB must take roughly >= 1s
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	payload := bytes.Repeat([]byte("x"), 192<<10)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Write(payload)
		c.Close()
	}()
	port := freePort(t)
	e := New()
	defer e.Close()
	rule := agentproto.ForwardRule{ID: "rl", Protocol: "tcp", Listen: "127.0.0.1:" + strconv.Itoa(port), Targets: []agentproto.ForwardTarget{{Address: ln.Addr().String()}},
		SpeedLimitBps: 1 << 20 * 8 / 8 * 1} // 1 Mbit/s = 131072 B/s
	rule.SpeedLimitBps = 1_048_576
	if err := e.Apply([]agentproto.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	c, err := net.Dial("tcp", rule.Listen)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, c)
	el := time.Since(start)
	if n != int64(len(payload)) {
		t.Fatalf("got %d bytes", n)
	}
	if el < 800*time.Millisecond {
		t.Fatalf("rate limit not enforced: %v", el)
	}
}

// Bug #9a: Changing only QuotaBytes updates remain atomically in-place without
// restarting the rule or dropping active TCP connections.
func TestInPlaceQuotaUpdateDoesNotRestartRule(t *testing.T) {
	target, _ := echoServer(t, "Q:")
	port := freePort(t)
	e := New()
	defer e.Close()

	rule := agentproto.ForwardRule{
		ID:         "q1",
		Protocol:   "tcp",
		Listen:     "127.0.0.1:" + strconv.Itoa(port),
		Targets:    []agentproto.ForwardTarget{{Address: target}},
		QuotaBytes: 1000,
	}
	if err := e.Apply([]agentproto.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", rule.Listen, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	rd := bufio.NewReader(c)
	io.WriteString(c, "one\n")
	if line, err := rd.ReadString('\n'); err != nil || strings.TrimSpace(line) != "Q:one" {
		t.Fatalf("before quota refresh: %q %v", line, err)
	}

	// Update ONLY QuotaBytes -> must NOT restart rule or drop c!
	rule.QuotaBytes = 5000
	if err := e.Apply([]agentproto.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "two\n")
	if line, err := rd.ReadString('\n'); err != nil || strings.TrimSpace(line) != "Q:two" {
		t.Fatalf("quota refresh dropped active connection: %q %v", line, err)
	}
	if st := e.Status(); len(st) != 1 || st[0].Conns != 1 {
		t.Fatalf("expected same active connection still tracked on rule: %+v", st)
	}
}

// Bug #9b: stopListening closes listeners without canceling active connections;
// active connections continue running until natural close or drainTimeout.
func TestGracefulDrainKeepsActiveConnectionsUntilTimeout(t *testing.T) {
	target, _ := echoServer(t, "D:")
	port := freePort(t)
	e := New()
	defer e.Close()

	rule := agentproto.ForwardRule{
		ID:       "dr1",
		Protocol: "tcp",
		Listen:   "127.0.0.1:" + strconv.Itoa(port),
		Targets:  []agentproto.ForwardTarget{{Address: target}},
		LB:       agentproto.LBParams{DrainSec: 1},
	}
	if err := e.Apply([]agentproto.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", rule.Listen, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	rd := bufio.NewReader(c)
	io.WriteString(c, "before\n")
	if line, err := rd.ReadString('\n'); err != nil || strings.TrimSpace(line) != "D:before" {
		t.Fatalf("initial echo failed: %q %v", line, err)
	}

	// Remove rule -> listener stops, but active connection stays alive during 1s drain!
	if err := e.Apply(nil); err != nil {
		t.Fatal(err)
	}
	// New connections to the old port must be refused
	if cNew, err := net.DialTimeout("tcp", rule.Listen, 200*time.Millisecond); err == nil {
		cNew.Close()
		t.Fatal("listener should be closed after rule removal")
	}
	// Existing connection MUST still echo during drain window
	io.WriteString(c, "during-drain\n")
	if line, err := rd.ReadString('\n'); err != nil || strings.TrimSpace(line) != "D:during-drain" {
		t.Fatalf("active connection killed immediately instead of draining: %q %v", line, err)
	}
	// After DrainSec (1s) elapses, straggler connection MUST be closed by drain cleanup
	time.Sleep(1300 * time.Millisecond)
	c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 16)
	if _, err := c.Read(buf); err == nil {
		t.Fatal("straggler connection stayed open past DrainSec")
	}
}

// Bug #9c: Passive failure with HealthCheck.Enabled == false does not permanently
// blackhole a target once it comes back online (all-down fallback + cooldown).
func TestPassiveTargetRecoversWithoutActiveHealthCheck(t *testing.T) {
	// Reserve a port that starts dead (not listening yet)
	deadPort := freePort(t)
	targetAddr := "127.0.0.1:" + strconv.Itoa(deadPort)
	port := freePort(t)
	e := New()
	defer e.Close()

	rule := agentproto.ForwardRule{
		ID:               "p1",
		Protocol:         "tcp",
		Listen:           "127.0.0.1:" + strconv.Itoa(port),
		Targets:          []agentproto.ForwardTarget{{Address: targetAddr}},
		ConnectTimeoutMs: 200,
		HealthCheck:      agentproto.HealthCheckSpec{Enabled: false, Fall: 1, CooldownSec: 60},
	}
	if err := e.Apply([]agentproto.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	// Trip passive Fall=1 while target is down
	if got := roundTrip(t, rule.Listen, "down"); got != "" {
		t.Fatalf("expected failure while target is down, got %q", got)
	}
	if st := e.Status(); len(st) != 1 || st[0].Targets[0].Healthy {
		t.Fatalf("expected target marked unhealthy after passive failure: %+v", st)
	}

	// Bring the target back up on deadPort
	ln, err := net.Listen("tcp", targetAddr)
	if err != nil {
		t.Fatalf("re-bind target %s: %v", targetAddr, err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadString('\n')
				if err == nil {
					io.WriteString(c, "BACK:"+line)
				}
			}(c)
		}
	}()

	// Even during cooldown, all-down fallback MUST pick the target and restore health!
	if got := roundTrip(t, rule.Listen, "hello"); got != "BACK:hello" {
		t.Fatalf("rule permanently stalled after passive failure: got %q", got)
	}
	if st := e.Status(); len(st) != 1 || !st[0].Targets[0].Healthy {
		t.Fatalf("expected target to recover to healthy after successful dial: %+v", st)
	}
}

// Bug #9d: udpLoop stays alive under rate limiting instead of exiting permanently.
func TestUDPLoopResilientUnderRateLimit(t *testing.T) {
	up, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := up.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = up.WriteToUDP(append([]byte("OK:"), b[:n]...), a)
		}
	}()
	port := freePort(t)
	e := New()
	defer e.Close()
	rule := agentproto.ForwardRule{
		ID:            "url",
		Protocol:      "udp",
		Listen:        "127.0.0.1:" + strconv.Itoa(port),
		Targets:       []agentproto.ForwardTarget{{Address: up.LocalAddr().String()}},
		SpeedLimitBps: 512_000, // 64 KB/s
	}
	if err := e.Apply([]agentproto.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", rule.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 2048)
	for i := 0; i < 3; i++ {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		msg := "pkt" + strconv.Itoa(i)
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		n, err := c.Read(buf)
		if err != nil || string(buf[:n]) != "OK:"+msg {
			t.Fatalf("packet %d failed: %q %v", i, string(buf[:n]), err)
		}
	}
}
