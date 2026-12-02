//go:build linux

package agent

import (
	"bytes"
	"context"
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
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

// LinuxSystem applies nftables, WireGuard and nginx configuration. It only
// touches objects it owns: the nft tables "mahiru_hop" / "mahiru_fwd",
// interfaces named "mh*" and nginx files prefixed "mahiru-".
type LinuxSystem struct {
	NginxHTTPDir   string
	NginxStreamDir string
	lastNginx      map[string]string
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
	if len(hops) == 0 {
		if have("nft") {
			run("nft", nil, "delete", "table", "inet", "mahiru_hop")
		}
		return nil
	}
	if !have("nft") {
		return errors.New("nftables (nft) is required for port hopping")
	}
	var b strings.Builder
	b.WriteString("table inet mahiru_hop\ndelete table inet mahiru_hop\ntable inet mahiru_hop {\n chain prerouting {\n  type nat hook prerouting priority dstnat; policy accept;\n")
	for _, h := range hops {
		fmt.Fprintf(&b, "  udp dport %d-%d redirect to :%d comment \"%s\"\n", h.FromPort, h.ToPort, h.Target, sanitize(h.ID))
	}
	b.WriteString(" }\n}\n")
	_, err := run("nft", []byte(b.String()), "-f", "-")
	return err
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
	if len(rules) == 0 {
		if have("nft") {
			run("nft", nil, "delete", "table", "ip", "mahiru_fwd")
			run("nft", nil, "delete", "table", "ip6", "mahiru_fwd")
		}
		return nil
	}
	if !have("nft") {
		return errors.New("nftables (nft) is not installed")
	}
	os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644)
	os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1"), 0o644)
	gen := func(family string) (string, bool) {
		var pre, post strings.Builder
		any := false
		for _, r := range rules {
			_, ps, err := net.SplitHostPort(r.Listen)
			if err != nil {
				continue
			}
			var ips []string
			port := ""
			for _, t := range r.Targets {
				h, p, err := net.SplitHostPort(t.Address)
				if err != nil {
					continue
				}
				addrs, err := net.LookupIP(h)
				if err != nil || len(addrs) == 0 {
					continue
				}
				for _, a := range addrs {
					if (family == "ip") == (a.To4() != nil) {
						ips = append(ips, a.String())
						break
					}
				}
				port = p
			}
			if len(ips) == 0 {
				continue
			}
			any = true
			for _, proto := range protosOf(r.Protocol) {
				dst := ips[0]
				if len(ips) > 1 {
					var m []string
					for i, ip := range ips {
						m = append(m, strconv.Itoa(i)+" : "+ip)
					}
					dst = fmt.Sprintf("numgen inc mod %d map { %s }", len(ips), strings.Join(m, ", "))
				}
				if family == "ip6" && len(ips) == 1 {
					dst = "[" + dst + "]"
				}
				fmt.Fprintf(&pre, "  %s dport %s dnat to %s:%s\n", proto, ps, dst, port)
				for _, ip := range ips {
					fmt.Fprintf(&post, "  %s daddr %s %s dport %s masquerade\n", family, ip, proto, port)
				}
			}
		}
		return fmt.Sprintf("table %[1]s mahiru_fwd\ndelete table %[1]s mahiru_fwd\ntable %[1]s mahiru_fwd {\n chain prerouting {\n  type nat hook prerouting priority dstnat; policy accept;\n%[2]s }\n chain postrouting {\n  type nat hook postrouting priority srcnat; policy accept;\n%[3]s }\n}\n", family, pre.String(), post.String()), any
	}
	for _, fam := range []string{"ip", "ip6"} {
		script, any := gen(fam)
		if !any {
			run("nft", nil, "delete", "table", fam, "mahiru_fwd")
			continue
		}
		if _, err := run("nft", []byte(script), "-f", "-"); err != nil {
			return err
		}
	}
	return nil
}

func protosOf(p string) []string {
	switch p {
	case "udp":
		return []string{"udp"}
	case "both":
		return []string{"tcp", "udp"}
	}
	return []string{"tcp"}
}

// ApplyWireGuard reconciles interfaces named mh*.
func (s *LinuxSystem) ApplyWireGuard(ifs []agentproto.WGInterface) error {
	want := map[string]agentproto.WGInterface{}
	for _, i := range ifs {
		if !strings.HasPrefix(i.Name, "mh") {
			return fmt.Errorf("interface %s: managed WireGuard interfaces must be named mh*", i.Name)
		}
		want[i.Name] = i
	}
	existing := map[string]bool{}
	if links, err := net.Interfaces(); err == nil {
		for _, l := range links {
			if strings.HasPrefix(l.Name, "mh") {
				existing[l.Name] = true
			}
		}
	}
	for name := range existing {
		if _, ok := want[name]; !ok {
			run("ip", nil, "link", "del", "dev", name)
		}
	}
	if len(want) == 0 {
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
		w := want[n]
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
		if w.Table != "off" {
			for _, p := range w.Peers {
				for _, cidr := range p.AllowedIPs {
					if cidr == "0.0.0.0/0" || cidr == "::/0" {
						continue // never hijack the default route
					}
					run("ip", nil, "route", "replace", cidr, "dev", n)
				}
			}
		}
	}
	return nil
}

// ApplyNginx writes Mahiru-owned nginx files, tests and reloads; on failure
// the previous files are restored.
func (s *LinuxSystem) ApplyNginx(cfg *agentproto.NginxConfig, certDir string) error {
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
