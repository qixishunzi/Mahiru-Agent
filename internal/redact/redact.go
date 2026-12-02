// Package redact masks sensitive values before they reach logs, audit diffs
// or API responses for under-privileged callers.
package redact

import (
	"regexp"
	"strings"
)

const mask = "******"

var sensitiveKeys = []string{
	"password", "passwd", "secret", "token", "private_key", "privatekey", "key_pem",
	"credential", "uuid", "psk", "preshared", "api_key", "apikey", "access_key",
	"secret_key", "auth", "cookie", "recovery", "totp", "smtp_pass", "bot_token",
	"webhook_url", "device_key", // notification channels: the URL / key is the credential
}

// IsSensitiveKey reports whether a field name should be masked.
func IsSensitiveKey(k string) bool {
	k = strings.ToLower(k)
	if k == "author" || k == "auth_user" || strings.HasSuffix(k, "_id") || strings.HasSuffix(k, "_at") {
		return false
	}
	for _, s := range sensitiveKeys {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

// Map returns a deep copy of m with sensitive keys masked.
func Map(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if IsSensitiveKey(k) {
			if s, ok := v.(string); ok && s == "" {
				out[k] = ""
			} else if v == nil {
				out[k] = nil
			} else {
				out[k] = mask
			}
			continue
		}
		out[k] = Value(v)
	}
	return out
}

// Value redacts nested maps and slices.
func Value(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return Map(t)
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = Value(e)
		}
		return out
	case string:
		return String(t)
	default:
		return v
	}
}

var (
	reURLToken   = regexp.MustCompile(`(/sub/)[A-Za-z0-9_\-]{8,}`)
	reBearer     = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9_\-\.]+`)
	reKV         = regexp.MustCompile(`(?i)((?:password|token|secret|credential|private_key)["']?\s*[:=]\s*["']?)[^"'\s,&}]+`)
	rePEMPrivate = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)
	reProxyURI   = regexp.MustCompile(`(?i)\b(vless|vmess|trojan|ss|hysteria2|hy2|tuic|anytls|socks5?|https?)://[^@\s/]+@`)
)

// String masks secrets that appear inside free text (log lines, errors).
func String(s string) string {
	if s == "" {
		return s
	}
	s = rePEMPrivate.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	s = reURLToken.ReplaceAllString(s, "${1}"+mask)
	s = reBearer.ReplaceAllString(s, "${1}"+mask)
	s = reKV.ReplaceAllString(s, "${1}"+mask)
	s = reProxyURI.ReplaceAllString(s, "${1}://"+mask+"@")
	return s
}
