package agent

import (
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

func filterIdentities(cfg map[string]any, blocked map[string]bool) {
	if ibs, ok := cfg["inbounds"].([]any); ok {
		for _, ib := range ibs {
			m, ok := ib.(map[string]any)
			if !ok {
				continue
			}
			if s, ok := m["settings"].(map[string]any); ok {
				if l, ok := filterList(s["clients"], blocked); ok {
					s["clients"] = l
				}
				if l, ok := filterList(s["accounts"], blocked); ok {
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
