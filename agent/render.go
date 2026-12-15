package agent

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

// RenderCore produces the configuration the embedded Xray runs: placeholders
// are substituted, Xray's error log goes to a file the agent can tail, and
// blocked identities are removed from inbound user lists. Routing rules are
// intentionally left untouched so blocking/unblocking users preserves the
// Xray skeleton hash and applies via hot syncUsers instead of a full restart
// (blocked identities are already rejected at admission by Limiter).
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

func deterministicBytes(seed string, n int) []byte {
	out := make([]byte, 0, n)
	for i := 0; len(out) < n; i++ {
		sum := sha256.Sum256([]byte(seed + ":" + strconv.Itoa(i)))
		need := n - len(out)
		if need > len(sum) {
			need = len(sum)
		}
		out = append(out, sum[:need]...)
	}
	return out
}

func dummyAccount(tag string) map[string]any {
	b := deterministicBytes("mahiru-blocked-account:"+tag, 16)
	h := hex.EncodeToString(b)
	return map[string]any{"user": "__mahiru_blocked_" + h, "pass": h}
}

func dummySSUser(tag string, settings map[string]any, first any) map[string]any {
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
	raw := deterministicBytes("mahiru-blocked-ss:"+tag+":"+strings.ToLower(method)+":"+strconv.Itoa(keyLen), keyLen)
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
			tag, _ := m["tag"].(string)
			proto, _ := m["protocol"].(string)
			if s, ok := m["settings"].(map[string]any); ok {
				if orig, ok := s["clients"].([]any); ok {
					l, _ := filterList(orig, blocked)
					if proto == "shadowsocks" && len(orig) > 0 && len(l) == 0 {
						method, _ := s["method"].(string)
						pw, _ := s["password"].(string)
						if strings.HasPrefix(strings.ToLower(method), "2022-") || pw != "" {
							l = []any{dummySSUser(tag, s, orig[0])}
						}
					}
					s["clients"] = l
				}
				if orig, ok := s["users"].([]any); ok {
					l, _ := filterList(orig, blocked)
					if len(orig) > 0 && len(l) == 0 {
						switch proto {
						case "shadowsocks":
							l = []any{dummySSUser(tag, s, orig[0])}
						case "http", "socks":
							l = []any{dummyAccount(tag)}
						}
					}
					s["users"] = l
				}
				if orig, ok := s["accounts"].([]any); ok {
					l, _ := filterList(orig, blocked)
					if len(orig) > 0 && len(l) == 0 {
						l = []any{dummyAccount(tag)}
					}
					s["accounts"] = l
				}
			}
		}
	}
}
