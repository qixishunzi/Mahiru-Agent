//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

// LinuxSystem applies nftables, WireGuard and nginx configuration. It only
// touches objects it owns: the nft tables "mahiru_hop" / "mahiru_fwd",
// interfaces named "mh*" and nginx files prefixed "mahiru-".
type LinuxSystem struct {
	NginxHTTPDir   string
	NginxStreamDir string
	mu             sync.Mutex
	lastNginx      map[string]string
	lastPortHops   string
	hasPortHops    bool
	lastNftFwd     string
	hasNftFwd      bool
	lastWG         string
	hasWG          bool
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// NewSystem returns the Linux system applier.
func NewSystem() System {
	return &LinuxSystem{NginxHTTPDir: "/etc/nginx/conf.d", NginxStreamDir: "/etc/nginx/mahiru-stream.d", lastNginx: map[string]string{}}
}

func run(name string, stdin []byte, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func have(bin string) bool { _, err := exec.LookPath(bin); return err == nil }

// ApplyPortHops redirects UDP port ranges to the inbound port (Hysteria2).
func (s *LinuxSystem) ApplyPortHops(hops []agentproto.PortHop) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(hops) == 0 {
		if s.hasPortHops && s.lastPortHops == "empty" {
			return nil
		}
		if have("nft") {
			run("nft", nil, "delete", "table", "inet", "mahiru_hop")
		}
		s.lastPortHops, s.hasPortHops = "empty", true
		return nil
	}
	if err := validatePortHops(hops); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("table inet mahiru_hop\ndelete table inet mahiru_hop\ntable inet mahiru_hop {\n chain prerouting {\n  type nat hook prerouting priority dstnat; policy accept;\n")
	for _, h := range hops {
		fmt.Fprintf(&b, "  udp dport %d-%d redirect to :%d comment \"%s\"\n", h.FromPort, h.ToPort, h.Target, sanitize(h.ID))
	}
	b.WriteString(" }\n}\n")
	script := b.String()
	dig := sha256Hex(script)
	if s.hasPortHops && s.lastPortHops == dig {
		return nil
	}
	if !have("nft") {
		s.hasPortHops, s.lastPortHops = false, ""
		return errors.New("nftables (nft) is required for port hopping")
	}
	if _, err := run("nft", []byte(script), "-f", "-"); err != nil {
		s.hasPortHops, s.lastPortHops = false, ""
		return err
	}
	s.lastPortHops, s.hasPortHops = dig, true
	return nil
}

func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '"' || r == '\\' || r == '\n' {
			return -1
		}
		return r
	}, s)
}

// ApplyNftForward installs kernel DNAT forwarding for rules using the
// nftables engine (no rate limits / health checks: rejected at validation).
func (s *LinuxSystem) ApplyNftForward(rules []agentproto.ForwardRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(rules) == 0 {
		if s.hasNftFwd && s.lastNftFwd == "empty" {
			return nil
		}
		if have("nft") {
			run("nft", nil, "delete", "table", "ip", "mahiru_fwd")
			run("nft", nil, "delete", "table", "ip6", "mahiru_fwd")
		}
		s.lastNftFwd, s.hasNftFwd = "empty", true
		return nil
	}
	ip4Script, ip6Script, err := buildNftForwardScripts(rules)
	if err != nil {
		return err
	}
	dig := sha256Hex(ip4Script + "\x00" + ip6Script)
	if s.hasNftFwd && s.lastNftFwd == dig {
		return nil
	}
	if !have("nft") {
		s.hasNftFwd, s.lastNftFwd = false, ""
		return errors.New("nftables (nft) is not installed")
	}
	os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644)
	os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1"), 0o644)
	for _, f := range []struct {
		family string
		script string
	}{
		{"ip", ip4Script},
		{"ip6", ip6Script},
	} {
		if f.script == "" {
			run("nft", nil, "delete", "table", f.family, "mahiru_fwd")
			continue
		}
		if _, err := run("nft", []byte(f.script), "-f", "-"); err != nil {
			s.hasNftFwd, s.lastNftFwd = false, ""
			return err
		}
	}
	s.lastNftFwd, s.hasNftFwd = dig, true
	return nil
}

// ApplyWireGuard reconciles interfaces named mh*.
func (s *LinuxSystem) ApplyWireGuard(ifs []agentproto.WGInterface) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	plans, err := planWireGuardInterfaces(ifs)
	if err != nil {
		return err
	}
	var dig string
	if len(plans) == 0 {
		dig = "empty"
	} else {
		sorted := make([]agentproto.WGInterface, len(plans))
		for i, p := range plans {
			sorted[i] = p.iface
		}
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
		raw, _ := json.Marshal(sorted)
		dig = sha256Hex(string(raw))
	}
	if s.hasWG && s.lastWG == dig {
		return nil
	}
	applied := false
	defer func() {
		if !applied {
			s.hasWG, s.lastWG = false, ""
		}
	}()
	want := make(map[string]wgPlan, len(plans))
	for _, p := range plans {
		want[p.iface.Name] = p
	}
	existing := map[string]bool{}
	if have("ip") {
		if out, err := run("ip", nil, "-o", "link", "show"); err == nil {
			for _, name := range parseManagedLinks(out) {
				existing[name] = true
			}
		}
	}
	if links, err := net.Interfaces(); err == nil {
		for _, l := range links {
			name, _, _ := strings.Cut(l.Name, "@")
			if strings.HasPrefix(name, "mh") && reManagedWGIface.MatchString(name) {
				existing[name] = true
			}
		}
	}
	for name := range existing {
		if _, ok := want[name]; !ok {
			run("ip", nil, "link", "del", "dev", name)
		}
	}
	if len(want) == 0 {
		s.lastWG, s.hasWG, applied = dig, true, true
		return nil
	}
	if !have("wg") && have("ip") {
		// installed on first use, like nginx: a WireGuard link or exit must
		// not need a manual step on the server
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		err := installPackage(ctx, "wireguard-tools", func(int, string) {})
		cancel()
		if err != nil {
			slog.Warn("installing wireguard-tools failed", "err", err)
		}
	}
	if !have("wg") || !have("ip") {
		return errors.New("wireguard-tools (wg) and iproute2 (ip) are required")
	}
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		plan := want[n]
		w := plan.iface
		if !existing[n] {
			if _, err := run("ip", nil, "link", "add", "dev", n, "type", "wireguard"); err != nil {
				return err
			}
		}
		var conf strings.Builder
		fmt.Fprintf(&conf, "[Interface]\nPrivateKey = %s\n", w.PrivateKey)
		if w.ListenPort > 0 {
			fmt.Fprintf(&conf, "ListenPort = %d\n", w.ListenPort)
		}
		for _, p := range w.Peers {
			fmt.Fprintf(&conf, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", p.PublicKey, strings.Join(p.AllowedIPs, ", "))
			if p.PresharedKey != "" {
				fmt.Fprintf(&conf, "PresharedKey = %s\n", p.PresharedKey)
			}
			if p.Endpoint != "" {
				fmt.Fprintf(&conf, "Endpoint = %s\n", p.Endpoint)
			}
			if p.KeepaliveSec > 0 {
				fmt.Fprintf(&conf, "PersistentKeepalive = %d\n", p.KeepaliveSec)
			}
		}
		tmp, err := os.CreateTemp("", "mh-wg-*.conf")
		if err != nil {
			return err
		}
		tmp.Chmod(0o600)
		tmp.WriteString(conf.String())
		tmp.Close()
		_, err = run("wg", nil, "setconf", n, tmp.Name())
		os.Remove(tmp.Name())
		if err != nil {
			return err
		}
		// Flush previous routes on dev n before re-adding addresses and current
		// peer AllowedIPs so removed CIDRs do not linger in the routing table.
		run("ip", nil, "route", "flush", "dev", n)
		run("ip", nil, "-6", "route", "flush", "dev", n)
		if plan.tableArg != "" {
			run("ip", nil, "route", "flush", "dev", n, "table", plan.tableArg)
			run("ip", nil, "-6", "route", "flush", "dev", n, "table", plan.tableArg)
		}
		run("ip", nil, "address", "flush", "dev", n)
		for _, a := range w.Addresses {
			if _, err := run("ip", nil, "address", "add", a, "dev", n); err != nil {
				return err
			}
		}
		if w.MTU > 0 {
			run("ip", nil, "link", "set", "mtu", strconv.Itoa(w.MTU), "dev", n)
		}
		if _, err := run("ip", nil, "link", "set", "up", "dev", n); err != nil {
			return err
		}
		if plan.manageRoutes {
			for _, pfx := range plan.routes {
				args := []string{"route", "replace", pfx.String(), "dev", n}
				if pfx.Addr().Is6() {
					args = append([]string{"-6"}, args...)
				}
				if plan.tableArg != "" {
					args = append(args, "table", plan.tableArg)
				}
				if _, err := run("ip", nil, args...); err != nil {
					return err
				}
			}
		}
	}
	s.lastWG, s.hasWG, applied = dig, true, true
	return nil
}

// ApplyNginx writes Mahiru-owned nginx files, tests and reloads; on failure
// the previous files are restored.
func (s *LinuxSystem) ApplyNginx(cfg *agentproto.NginxConfig, certDir string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var files []agentproto.ManagedFile
	if cfg != nil {
		files = cfg.Files
	}
	if len(files) == 0 && len(s.lastNginx) == 0 {
		return nil
	}
	if !have("nginx") {
		return errors.New("nginx is not installed (install it from the panel first)")
	}
	needStream := false
	for _, f := range files {
		if f.Kind == "stream" {
			needStream = true
		}
		// checked before anything is written: nginx runs these files as root
		if err := CheckNginxContent(strings.ReplaceAll(f.Content, agentproto.PlaceholderCertDir, certDir), certDir); err != nil {
			return fmt.Errorf("refusing nginx file %q: %w", f.Name, err)
		}
	}
	if needStream {
		main, _ := os.ReadFile("/etc/nginx/nginx.conf")
		if !bytes.Contains(main, []byte("mahiru-stream.d")) {
			return errors.New("nginx.conf has no `include /etc/nginx/mahiru-stream.d/*.conf;` inside a stream {} block; Mahiru does not edit nginx.conf — add the include once by hand")
		}
		os.MkdirAll(s.NginxStreamDir, 0o755)
	}
	backup := map[string][]byte{}
	existing, _ := filepath.Glob(filepath.Join(s.NginxHTTPDir, "mahiru-*.conf"))
	streamExisting, _ := filepath.Glob(filepath.Join(s.NginxStreamDir, "mahiru-*.conf"))
	for _, p := range append(existing, streamExisting...) {
		b, _ := os.ReadFile(p)
		backup[p] = b
	}
	restore := func() {
		for _, p := range append(existing, streamExisting...) {
			os.WriteFile(p, backup[p], 0o644)
		}
	}
	written := map[string]bool{}
	for _, f := range files {
		name := filepath.Base(f.Name)
		if !strings.HasPrefix(name, "mahiru-") || !strings.HasSuffix(name, ".conf") {
			return fmt.Errorf("refusing to write unmanaged nginx file %q", f.Name)
		}
		dir := s.NginxHTTPDir
		if f.Kind == "stream" {
			dir = s.NginxStreamDir
		}
		p := filepath.Join(dir, name)
		content := strings.ReplaceAll(f.Content, agentproto.PlaceholderCertDir, certDir)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			restore()
			return err
		}
		written[p] = true
	}
	for _, p := range append(existing, streamExisting...) {
		if !written[p] {
			os.Remove(p)
		}
	}
	if _, err := run("nginx", nil, "-t"); err != nil {
		for p := range written {
			if _, ok := backup[p]; !ok {
				os.Remove(p)
			}
		}
		restore()
		return err
	}
	if _, err := run("nginx", nil, "-s", "reload"); err != nil {
		if have("systemctl") {
			if _, err2 := run("systemctl", nil, "reload", "nginx"); err2 != nil {
				return err
			}
		} else {
			return err
		}
	}
	s.lastNginx = map[string]string{}
	for p := range written {
		s.lastNginx[p] = "1"
	}
	return nil
}
