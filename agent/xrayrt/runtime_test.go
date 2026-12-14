package xrayrt

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agent/limiter"
)

func uuid() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

type user struct{ id, email string }

func serverConfig(port int, users ...user) []byte {
	var clients []map[string]any
	for _, u := range users {
		clients = append(clients, map[string]any{"id": u.id, "email": u.email})
	}
	if clients == nil {
		clients = []map[string]any{}
	}
	cfg := map[string]any{
		"log":   map[string]any{"loglevel": "warning", "access": "none"},
		"stats": map[string]any{},
		"policy": map[string]any{"levels": map[string]any{"0": map[string]any{"statsUserUplink": true, "statsUserDownlink": true}},
			"system": map[string]any{"statsInboundUplink": true, "statsInboundDownlink": true}},
		"inbounds": []any{map[string]any{"tag": "in-vless", "listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings": map[string]any{"clients": clients, "decryption": "none"}}},
		// Xray blocks private / loopback targets for proxied users by default;
		// the test origin runs on loopback.
		"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom",
			"settings": map[string]any{"firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}},
	}
	b, _ := json.Marshal(cfg)
	return b
}

func clientConfig(httpPort, serverPort int, id string) []byte {
	cfg := map[string]any{
		"log":      map[string]any{"loglevel": "warning", "access": "none"},
		"inbounds": []any{map[string]any{"tag": "http", "listen": "127.0.0.1", "port": httpPort, "protocol": "http"}},
		"outbounds": []any{map[string]any{"tag": "proxy", "protocol": "vless", "settings": map[string]any{
			"address": "127.0.0.1", "port": serverPort, "id": id, "encryption": "none"}}},
	}
	b, _ := json.Marshal(cfg)
	return b
}

// fetch downloads n bytes from origin through the HTTP proxy.
func fetch(proxyPort int, origin string, n int) (int64, time.Duration, error) {
	pu, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(proxyPort))
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}, Timeout: 20 * time.Second}
	start := time.Now()
	resp, err := c.Get(origin + "/?n=" + strconv.Itoa(n))
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	got, err := io.Copy(io.Discard, resp.Body)
	return got, time.Since(start), err
}

func origin() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		chunk := make([]byte, 32<<10)
		for n > 0 {
			k := min(n, len(chunk))
			if _, err := w.Write(chunk[:k]); err != nil {
				return
			}
			n -= k
		}
	}))
}

// Real Xray, in-process: traffic accounting, live user changes, speed limits
// and the kill switch, end to end through a VLESS client.
func TestEmbeddedXrayEndToEnd(t *testing.T) {
	org := origin()
	defer org.Close()
	lim := limiter.New()
	SetAdmitter(lim.Admit)
	defer SetAdmitter(nil)

	sp := freePort(t)
	alice := user{uuid(), "u.usr1.nod1"}
	bob := user{uuid(), "u.usr2.nod1"}
	srv := New()
	defer srv.Stop()
	if err := Validate(serverConfig(sp, alice)); err != nil {
		t.Fatal(err)
	}
	if hot, err := srv.Apply(serverConfig(sp, alice), false); err != nil || hot {
		t.Fatalf("first apply must start the core: hot=%v err=%v", hot, err)
	}

	ap, bp := freePort(t), freePort(t)
	ca, cb := New(), New()
	defer ca.Stop()
	defer cb.Stop()
	if _, err := ca.Apply(clientConfig(ap, sp, alice.id), false); err != nil {
		t.Fatal(err)
	}
	if _, err := cb.Apply(clientConfig(bp, sp, bob.id), false); err != nil {
		t.Fatal(err)
	}

	// 1. alice works, bob is unknown
	if got, _, err := fetch(ap, org.URL, 300_000); err != nil || got != 300_000 {
		t.Fatalf("alice download: %d %v", got, err)
	}
	if got, _, err := fetch(bp, org.URL, 1000); err == nil && got == 1000 {
		t.Fatal("bob is not a user yet")
	}
	// connection-level counters are bumped after each write returns: let the
	// last one land (in production the next collection picks it up anyway)
	time.Sleep(200 * time.Millisecond)
	users, inb, _ := srv.TakeStats()
	// Billing uses the per-user counters (exact). Upstream's connection-level
	// inbound counter misses part of the first VLESS response write, so it is
	// only sanity-checked.
	if users[alice.email].Down < 300_000 || inb["in-vless"].Down < 290_000 {
		t.Fatalf("traffic not accounted: users=%v inbounds=%v", users, inb)
	}

	// 2. add bob without restarting the core
	before := srv.Status().Restarts
	if hot, err := srv.Apply(serverConfig(sp, alice, bob), false); err != nil || !hot {
		t.Fatalf("adding a user must be live: hot=%v err=%v", hot, err)
	}
	if srv.Status().Restarts != before {
		t.Fatal("core restarted for a user change")
	}
	if got, _, err := fetch(bp, org.URL, 100_000); err != nil || got != 100_000 {
		t.Fatalf("bob after live add: %d %v", got, err)
	}

	// 3. per-user speed limit (8 Mbit/s = 1 MB/s down) applies live
	lim.SetLimits(map[string]limiter.UserLimit{"usr1": {DownBps: 8_000_000}}, nil)
	got, el, err := fetch(ap, org.URL, 2_000_000)
	if err != nil || got != 2_000_000 {
		t.Fatalf("limited download: %d %v", got, err)
	}
	if el < 1500*time.Millisecond || el > 4*time.Second {
		t.Fatalf("2 MB at 1 MB/s took %v", el)
	}
	if _, el, _ := fetch(bp, org.URL, 2_000_000); el > time.Second {
		t.Fatalf("bob is not limited but took %v", el)
	}
	lim.SetLimits(nil, nil)

	// 4. kill switch: an active download is cut off when the user is blocked
	lim.SetLimits(map[string]limiter.UserLimit{"usr2": {DownBps: 4_000_000}}, nil)
	res := make(chan int64, 1)
	go func() { n, _, _ := fetch(bp, org.URL, 5_000_000); res <- n }()
	time.Sleep(700 * time.Millisecond)
	lim.SetBlocked(map[string]bool{bob.email: true})
	select {
	case n := <-res:
		if n >= 5_000_000 {
			t.Fatal("blocked user finished the download")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked connection was not torn down")
	}
	lim.SetBlocked(nil)
	lim.SetLimits(nil, nil)

	// 5. remove alice live: her new connections fail, bob keeps working
	if hot, err := srv.Apply(serverConfig(sp, bob), false); err != nil || !hot {
		t.Fatalf("removing a user must be live: hot=%v err=%v", hot, err)
	}
	if got, _, err := fetch(ap, org.URL, 1000); err == nil && got == 1000 {
		t.Fatal("removed user still has access")
	}
	if got, _, err := fetch(bp, org.URL, 1000); err != nil || got != 1000 {
		t.Fatalf("bob after alice was removed: %d %v", got, err)
	}

	// 6. a structural change restarts; a broken config is rejected and the
	// running one stays
	if err := Validate([]byte(strings.Replace(string(serverConfig(sp, bob)), `"vless"`, `"no-such-protocol"`, 1))); err == nil {
		t.Fatal("invalid protocol accepted")
	}
	if got, _, err := fetch(bp, org.URL, 1000); err != nil || got != 1000 {
		t.Fatalf("running config disturbed by validation: %v", err)
	}

	// 7. Stopping Xray harvests uncollected traffic counters so TakeStats loses nothing
	_, _, _ = srv.TakeStats()
	if got, _, err := fetch(bp, org.URL, 150_000); err != nil || got != 150_000 {
		t.Fatalf("bob download before Stop: %d %v", got, err)
	}
	time.Sleep(150 * time.Millisecond)
	srv.Stop()
	usersAfterStop, _, _ := srv.TakeStats()
	if usersAfterStop[bob.email].Down < 150_000 {
		t.Fatalf("counters lost on srv.Stop(): %v", usersAfterStop)
	}
}

func TestFakeDNSFeatureCompiledIn(t *testing.T) {
	cfg := []byte(`{
		"log": {"loglevel": "warning", "access": "none"},
		"dns": {"servers": ["fakedns"]},
		"fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 1024}],
		"outbounds": [{"tag": "direct", "protocol": "freedom"}]
	}`)
	if err := Validate(cfg); err != nil {
		t.Fatalf("fakedns config rejected: %v", err)
	}
}
