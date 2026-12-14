package agent

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

// RenderCore produces the configuration the embedded Xray runs: placeholders
// are substituted, Xray's error log goes to a file the agent can tail, and
// blocked identities are removed from inbound user lists and from
// user-matching routing rules (a rule whose user list becomes empty is
// dropped so it can never turn into a match-all rule).
// dnsStatus is the server's resolver (DNSEnv.Status), used in DNS auto mode.
func RenderCore(cc agentproto.CoreConfig, certDir, dataDir string, blocked map[string]bool, dnsStatus string) ([]byte, error) {
	raw := string(cc.Config)
	raw = strings.ReplaceAll(raw, agentproto.PlaceholderCertDir, jsonEscape(certDir))
	raw = strings.ReplaceAll(raw, agentproto.PlaceholderDataDir, jsonEscape(dataDir))
	var cfg map[string]any
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return nil, err
	}
	lg, _ := cfg["log"].(map[string]any)
	if lg == nil {
		lg = map[string]any{}
	}
	if _, ok := lg["error"]; !ok && dataDir != "" {
		lg["error"] = XrayLogPath(dataDir)
	}
	if _, ok := lg["access"]; !ok {
		lg["access"] = "none"
	}
	cfg["log"] = lg
	if len(blocked) > 0 {
		filterIdentities(cfg, blocked)
	}
	if cc.DNSAuto {
		applyDNSAuto(cfg, dnsStatus)
	}
	return json.Marshal(cfg)
}

// XrayLogPath is where the embedded Xray writes its error log.
func XrayLogPath(dataDir string) string { return filepath.Join(dataDir, "xray-error.log") }

func jsonEscape(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

func isBlocked(m map[string]any, blocked map[string]bool) bool {
	for _, k := range []string{"email", "name", "username", "user"} {
		if v, ok := m[k].(string); ok && blocked[v] {
			return true
		}
	}
	return false
}

func filterList(v any, blocked map[string]bool) ([]any, bool) {
	l, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]any, 0, len(l))
	for _, e := range l {
		if m, ok := e.(map[string]any); ok && isBlocked(m, blocked) {
			continue
		}
		out = append(out, e)
	}
	return out, true
}

func filterStrings(v any, blocked map[string]bool) ([]any, bool, bool) {
	l, ok := v.([]any)
	if !ok {
		return nil, false, false
	}
	out := make([]any, 0, len(l))
	changed := false
	for _, e := range l {
		if s, ok := e.(string); ok && blocked[s] {
			changed = true
			continue
		}
		out = append(out, e)
	}
	return out, true, changed
}

func dummyAccount() map[string]any {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	randHex := hex.EncodeToString(b)
	return map[string]any{"user": "__mahiru_blocked_" + randHex, "pass": randHex}
}

func dummySSUser(settings map[string]any, first any) map[string]any {
	method, _ := settings["method"].(string)
	keyLen := 32
	if strings.EqualFold(method, "2022-blake3-aes-128-gcm") {
		keyLen = 16
	}
	var userMethod string
	if m, ok := first.(map[string]any); ok {
		userMethod, _ = m["method"].(string)
		if pw, ok := m["password"].(string); ok && pw != "" {
			if raw, err := base64.StdEncoding.DecodeString(pw); err == nil && len(raw) > 0 {
				if !strings.HasPrefix(strings.ToLower(method), "2022-") || len(raw) == 16 || len(raw) == 32 {
					keyLen = len(raw)
				}
			}
		}
	}
	raw := make([]byte, keyLen)
	_, _ = rand.Read(raw)
	out := map[string]any{
		"email":    "u.__mahiru_blocked__",
		"password": base64.StdEncoding.EncodeToString(raw),
	}
	if userMethod != "" && !strings.HasPrefix(strings.ToLower(method), "2022-") {
		out["method"] = userMethod
	}
	return out
}

func filterIdentities(cfg map[string]any, blocked map[string]bool) {
	if ibs, ok := cfg["inbounds"].([]any); ok {
		for _, ib := range ibs {
			m, ok := ib.(map[string]any)
			if !ok {
				continue
			}
			proto, _ := m["protocol"].(string)
			if s, ok := m["settings"].(map[string]any); ok {
				if orig, ok := s["clients"].([]any); ok {
					l, _ := filterList(orig, blocked)
					if proto == "shadowsocks" && len(orig) > 0 && len(l) == 0 {
						method, _ := s["method"].(string)
						pw, _ := s["password"].(string)
						if strings.HasPrefix(strings.ToLower(method), "2022-") || pw != "" {
							l = []any{dummySSUser(s, orig[0])}
						}
					}
					s["clients"] = l
				}
				if orig, ok := s["users"].([]any); ok {
					l, _ := filterList(orig, blocked)
					if len(orig) > 0 && len(l) == 0 {
						switch proto {
						case "shadowsocks":
							l = []any{dummySSUser(s, orig[0])}
						case "http", "socks":
							l = []any{dummyAccount()}
						}
					}
					s["users"] = l
				}
				if orig, ok := s["accounts"].([]any); ok {
					l, _ := filterList(orig, blocked)
					if len(orig) > 0 && len(l) == 0 {
						l = []any{dummyAccount()}
					}
					s["accounts"] = l
				}
			}
		}
	}
	// routing rules
	if r, ok := cfg["routing"].(map[string]any); ok {
		if rules, ok := r["rules"].([]any); ok {
			var kept []any
			for _, rule := range rules {
				m, ok := rule.(map[string]any)
				if !ok {
					kept = append(kept, rule)
					continue
				}
				if l, ok, changed := filterStrings(m["user"], blocked); ok && changed {
					if len(l) == 0 {
						continue
					}
					m["user"] = l
				}
				kept = append(kept, m)
			}
			r["rules"] = kept
		}
	}
}
