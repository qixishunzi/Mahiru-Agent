package xrayrt

import (
	"encoding/json"
	"testing"
)

// memoryUser must build a user for every protocol whose users change live,
// using the inbound settings the panel compiles.
func TestMemoryUserForHotProtocols(t *testing.T) {
	cases := map[string]struct{ inbound, client string }{
		"vless":     {`{"protocol":"vless","settings":{"decryption":"none","clients":[]}}`, `{"id":"11111111-1111-4111-8111-111111111111","email":"u.a.n","flow":"xtls-rprx-vision"}`},
		"vmess":     {`{"protocol":"vmess","settings":{"clients":[]}}`, `{"id":"11111111-1111-4111-8111-111111111111","email":"u.a.n"}`},
		"trojan":    {`{"protocol":"trojan","settings":{"clients":[]}}`, `{"password":"pw","email":"u.a.n"}`},
		"ss-aead":   {`{"protocol":"shadowsocks","settings":{"network":"tcp,udp","clients":[]}}`, `{"password":"pw","method":"aes-128-gcm","email":"u.a.n"}`},
		"ss-2022":   {`{"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-128-gcm","password":"MTIzNDU2Nzg5MDEyMzQ1Ng==","network":"tcp,udp","clients":[]}}`, `{"password":"YWJjZGVmZ2hpamtsbW5vcA==","email":"u.a.n"}`},
		"hysteria2": {`{"protocol":"hysteria","settings":{"version":2,"clients":[]}}`, `{"auth":"pw","email":"u.a.n"}`},
	}
	for name, c := range cases {
		u, err := memoryUser(json.RawMessage(c.inbound), json.RawMessage(c.client))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if u.Email != "u.a.n" || u.Account == nil {
			t.Errorf("%s: bad user %+v", name, u)
		}
	}
}
