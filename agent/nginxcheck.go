package agent

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"
)

// The panel renders managed nginx files from validated fields; nginx runs
// them as root. As a second line of defence the agent refuses a file that
// uses directives the panel never renders and that would let whoever
// controls the panel (or its database) write or read arbitrary files, load
// code, or pull in other configuration.

// nginxDenied are refused directive names (exact match).
var nginxDenied = map[string]bool{
	"log_format": true, "access_log": true, "error_log": true, "include": true, "load_module": true,
	"alias": true, "user": true, "pid": true, "env": true, "daemon": true, "working_directory": true,
	"ssl_password_file": true, "ssl_dhparam": true, "ssl_trusted_certificate": true, "ssl_client_certificate": true,
	"ssl_crl": true, "ssl_stapling_file": true, "ssl_session_ticket_key": true, "ssl_engine": true,
	"auth_basic_user_file": true, "client_body_temp_path": true,
	"proxy_store": true, "fastcgi_store": true, "uwsgi_store": true, "scgi_store": true,
	"dav_methods": true, "dav_access": true, "create_full_put_path": true,
	"secure_link_secret": true, "geoip_country": true, "geoip_city": true, "geoip_org": true, "geoip2": true,
	"mirror": true, "lock_file": true, "thread_pool": true, "ssl_conf_command": true,
}

// nginxDeniedPart are refused when part of a directive name (embedded
// scripting modules, temp/cache paths that create files where nginx points them).
var nginxDeniedPart = []string{"lua", "perl", "_temp_path", "_cache_path", "njs"}

// CheckNginxContent checks a managed nginx file after the certificate
// directory placeholder has been replaced.
func CheckNginxContent(content, certDir string) error {
	if strings.ContainsAny(content, "\\\x00") {
		return fmt.Errorf("nginx file contains a backslash or NUL byte")
	}
	stmts, err := nginxStatements(content)
	if err != nil {
		return err
	}
	certDir = path.Clean(filepath.ToSlash(certDir))
	for _, st := range stmts {
		name := strings.ToLower(st[0])
		if nginxDenied[name] || strings.HasPrefix(name, "js_") {
			return fmt.Errorf("nginx directive %q is not allowed in Mahiru-managed files", st[0])
		}
		for _, p := range nginxDeniedPart {
			if strings.Contains(name, p) {
				return fmt.Errorf("nginx directive %q is not allowed in Mahiru-managed files", st[0])
			}
		}
		switch name {
		case "ssl_certificate", "ssl_certificate_key":
			if len(st) != 2 || !underDir(st[1], certDir) {
				return fmt.Errorf("%s must point into %s", name, certDir)
			}
		case "root":
			if len(st) != 2 || !underDir(st[1], "/var/www") {
				return fmt.Errorf("root must point into /var/www")
			}
		}
	}
	return nil
}

// underDir reports whether p is an absolute path strictly inside dir (nginx
// paths are always slash-separated).
func underDir(p, dir string) bool {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.Contains(p, "$") {
		return false
	}
	d := strings.TrimSuffix(dir, "/")
	return strings.HasPrefix(path.Clean(p), d+"/")
}

// nginxStatements splits a configuration into statements (directive name and
// arguments) the way nginx tokenises it: whitespace separates words, quotes
// group them, "#" at the start of a word comments to the end of the line,
// and ";", "{" and "}" end a statement. Block openers are returned as
// statements too ("server", "location /x" …).
func nginxStatements(s string) ([][]string, error) {
	var out [][]string
	var cur []string
	var word strings.Builder
	inWord := false
	flushWord := func() {
		if inWord {
			cur = append(cur, word.String())
			word.Reset()
			inWord = false
		}
	}
	endStmt := func() {
		flushWord()
		if len(cur) > 0 {
			out = append(out, cur)
		}
		cur = nil
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '#' && !inWord:
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case ch == '"' || ch == '\'':
			if inWord {
				// nginx only treats a quote as a delimiter at the start of a word
				word.WriteByte(ch)
				continue
			}
			j := strings.IndexByte(s[i+1:], ch)
			if j < 0 {
				return nil, fmt.Errorf("unterminated quote in nginx file")
			}
			cur = append(cur, s[i+1:i+1+j])
			i += j + 1
		case ch == ';' || ch == '{' || ch == '}':
			if ch == '}' {
				flushWord()
				if len(cur) > 0 {
					return nil, fmt.Errorf("nginx statement %q is not terminated", strings.Join(cur, " "))
				}
				continue
			}
			endStmt()
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
			flushWord()
		default:
			word.WriteByte(ch)
			inWord = true
		}
	}
	flushWord()
	if len(cur) > 0 {
		return nil, fmt.Errorf("nginx statement %q is not terminated", strings.Join(cur, " "))
	}
	return out, nil
}
