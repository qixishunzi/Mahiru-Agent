package xrayrt

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agent/limiter"
)

func socksServerConfig(port int, accounts map[string]string) []byte {
	var acc []map[string]any
	for u, p := range accounts {
		acc = append(acc, map[string]any{"user": u, "pass": p})
	}
	cfg := map[string]any{
		"log":    map[string]any{"loglevel": "warning", "access": "none"},
		"stats":  map[string]any{},
		"policy": map[string]any{"levels": map[string]any{"0": map[string]any{"statsUserUplink": true, "statsUserDownlink": true}}},
		"inbounds": []any{map[string]any{"tag": "in-socks", "listen": "127.0.0.1", "port": port, "protocol": "socks",
			"settings": map[string]any{"auth": "password", "accounts": acc, "udp": false}}},
		"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom",
			"settings": map[string]any{"firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}},
	}
	b, _ := json.Marshal(cfg)
	return b
}

func fetchSocks(port int, user, pass, origin string, n int) (int64, time.Duration, error) {
	pu := &url.URL{Scheme: "socks5", User: url.UserPassword(user, pass), Host: "127.0.0.1:" + strconv.Itoa(port)}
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

// Xray names a SOCKS connection after the account's user name. Mahiru uses
// the user identity as that name, so SOCKS users are accounted and limited
// like VLESS users (only without live add/remove: a user change restarts).
func TestEmbeddedXraySocksUsers(t *testing.T) {
	org := origin()
	defer org.Close()
	lim := limiter.New()
	SetAdmitter(lim.Admit)
	defer SetAdmitter(nil)

	sp := freePort(t)
	const carol, pass = "u.usr3.nod2", "carol-secret"
	srv := New()
	defer srv.Stop()
	if _, err := srv.Apply(socksServerConfig(sp, map[string]string{carol: pass}), false); err != nil {
		t.Fatal(err)
	}

	if got, _, err := fetchSocks(sp, carol, pass, org.URL, 300_000); err != nil || got != 300_000 {
		t.Fatalf("carol download: %d %v", got, err)
	}
	if _, _, err := fetchSocks(sp, carol, "wrong", org.URL, 1000); err == nil {
		t.Fatal("wrong password accepted")
	}
	time.Sleep(200 * time.Millisecond)
	users, _, _ := srv.TakeStats()
	if users[carol].Down < 300_000 {
		t.Fatalf("SOCKS user traffic not accounted: %v", users)
	}

	// per-user speed limit: 8 Mbit/s = 1 MB/s down
	lim.SetLimits(map[string]limiter.UserLimit{"usr3": {DownBps: 8_000_000}}, nil)
	got, el, err := fetchSocks(sp, carol, pass, org.URL, 2_000_000)
	if err != nil || got != 2_000_000 {
		t.Fatalf("limited download: %d %v", got, err)
	}
	if el < 1500*time.Millisecond || el > 4*time.Second {
		t.Fatalf("2 MB at 1 MB/s took %v", el)
	}
	lim.SetLimits(nil, nil)

	// blocked identity is refused
	lim.SetBlocked(map[string]bool{carol: true})
	if got, _, err := fetchSocks(sp, carol, pass, org.URL, 1000); err == nil && got == 1000 {
		t.Fatal("blocked SOCKS user still connects")
	}
	lim.SetBlocked(nil)

	// a user change is applied with a restart (SOCKS has no live user manager)
	const dave, dpass = "u.usr4.nod2", "dave-secret"
	hot, err := srv.Apply(socksServerConfig(sp, map[string]string{carol: pass, dave: dpass}), false)
	if err != nil || hot {
		t.Fatalf("SOCKS user change: hot=%v err=%v", hot, err)
	}
	if got, _, err := fetchSocks(sp, dave, dpass, org.URL, 1000); err != nil || got != 1000 {
		t.Fatalf("dave after restart: %d %v", got, err)
	}
}
