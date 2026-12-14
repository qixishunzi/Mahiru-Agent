package agent

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

type nftTarget struct {
	ip   netip.Addr
	port int
}

type parsedNftRule struct {
	id         string
	listenIP   netip.Addr
	listenPort int
	portCount  int
	protos     []string
	v4Targets  []nftTarget
	v6Targets  []nftTarget
	hasAllow   bool
	allow4     []netip.Prefix
	allow6     []netip.Prefix
	deny4      []netip.Prefix
	deny6      []netip.Prefix
}

func nftProtos(p string) ([]string, error) {
	switch p {
	case "", "tcp":
		return []string{"tcp"}, nil
	case "udp":
		return []string{"udp"}, nil
	case "both":
		return []string{"tcp", "udp"}, nil
	default:
		return nil, fmt.Errorf("unsupported forward protocol %q", p)
	}
}

func parseNftPrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if pfx, err := netip.ParsePrefix(s); err == nil {
		if !pfx.IsValid() || pfx.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid prefix %q", raw)
		}
		addr := pfx.Addr()
		if addr.Is4In6() {
			bits := pfx.Bits() - 96
			if bits < 0 {
				bits = 0
			}
			return netip.PrefixFrom(addr.Unmap(), bits).Masked(), nil
		}
		return pfx.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid address or prefix %q", raw)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func parseNftRules(rules []agentproto.ForwardRule) ([]parsedNftRule, error) {
	out := make([]parsedNftRule, 0, len(rules))
	for _, r := range rules {
		id := r.ID
		if id == "" {
			id = r.Listen
		}
		if r.PortCount < 0 {
			return nil, fmt.Errorf("nftables rule %s: negative port_count %d", id, r.PortCount)
		}
		count := max(r.PortCount, 1)
		listenHost, ps, err := net.SplitHostPort(r.Listen)
		if err != nil {
			return nil, fmt.Errorf("nftables rule %s: invalid listen %q: %w", id, r.Listen, err)
		}
		listenPort, err := strconv.Atoi(ps)
		if err != nil || listenPort < 1 || listenPort > 65535 {
			return nil, fmt.Errorf("nftables rule %s: invalid listen port %q", id, ps)
		}
		if listenPort+count-1 > 65535 {
			return nil, fmt.Errorf("nftables rule %s: listen port range %d..%d exceeds 65535", id, listenPort, listenPort+count-1)
		}
		var lip netip.Addr
		if listenHost != "" {
			a, err := netip.ParseAddr(listenHost)
			if err != nil || !a.IsValid() || a.Zone() != "" {
				return nil, fmt.Errorf("nftables rule %s: listen host %q must be an IP literal", id, listenHost)
			}
			lip = a.Unmap()
		}
		protos, err := nftProtos(r.Protocol)
		if err != nil {
			return nil, fmt.Errorf("nftables rule %s: %w", id, err)
		}
		if len(r.Targets) == 0 {
			return nil, fmt.Errorf("nftables rule %s: no targets", id)
		}
		pr := parsedNftRule{
			id:         id,
			listenIP:   lip,
			listenPort: listenPort,
			portCount:  count,
			protos:     protos,
			hasAllow:   len(r.ACL.Allow) > 0,
		}
		for _, t := range r.Targets {
			th, tp, err := net.SplitHostPort(t.Address)
			if err != nil {
				return nil, fmt.Errorf("nftables rule %s: invalid target %q: %w", id, t.Address, err)
			}
			tip, err := netip.ParseAddr(th)
			if err != nil || !tip.IsValid() || tip.Zone() != "" {
				return nil, fmt.Errorf("nftables rule %s: target host %q must be an IPv4 or IPv6 literal", id, th)
			}
			tip = tip.Unmap()
			tport, err := strconv.Atoi(tp)
			if err != nil || tport < 1 || tport > 65535 {
				return nil, fmt.Errorf("nftables rule %s: invalid target port %q", id, tp)
			}
			if tport+count-1 > 65535 {
				return nil, fmt.Errorf("nftables rule %s: target port range %d..%d exceeds 65535", id, tport, tport+count-1)
			}
			nt := nftTarget{ip: tip, port: tport}
			if tip.Is4() {
				pr.v4Targets = append(pr.v4Targets, nt)
			} else {
				pr.v6Targets = append(pr.v6Targets, nt)
			}
		}
		if len(pr.v4Targets) > 1 && count > 500 && !sameTargetPorts(pr.v4Targets, listenPort) {
			return nil, fmt.Errorf("nftables rule %s: multi-target port range > 500 requires target port equal to listen port", id)
		}
		if len(pr.v6Targets) > 1 && count > 500 && !sameTargetPorts(pr.v6Targets, listenPort) {
			return nil, fmt.Errorf("nftables rule %s: multi-target port range > 500 requires target port equal to listen port", id)
		}
		for _, raw := range r.ACL.Allow {
			pfx, err := parseNftPrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("nftables rule %s: invalid ACL allow %q: %w", id, raw, err)
			}
			if pfx.Addr().Is4() {
				pr.allow4 = append(pr.allow4, pfx)
			} else {
				pr.allow6 = append(pr.allow6, pfx)
			}
		}
		for _, raw := range r.ACL.Deny {
			pfx, err := parseNftPrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("nftables rule %s: invalid ACL deny %q: %w", id, raw, err)
			}
			if pfx.Addr().Is4() {
				pr.deny4 = append(pr.deny4, pfx)
			} else {
				pr.deny6 = append(pr.deny6, pfx)
			}
		}
		out = append(out, pr)
	}
	return out, nil
}

func sameTargetPorts(ts []nftTarget, port int) bool {
	for _, t := range ts {
		if t.port != port {
			return false
		}
	}
	return true
}

func fmtNftTarget(family string, ip netip.Addr, portSpec string) string {
	if portSpec == "" {
		return ip.String()
	}
	if family == "ip6" {
		return "[" + ip.String() + "]:" + portSpec
	}
	return ip.String() + ":" + portSpec
}

func joinNftPrefixes(ps []netip.Prefix) string {
	ss := make([]string, len(ps))
	for i, p := range ps {
		ss[i] = p.String()
	}
	return strings.Join(ss, ", ")
}

func renderNftFamily(family string, rules []parsedNftRule) string {
	var pre, post strings.Builder
	seenMasq := map[string]bool{}
	any := false
	for _, r := range rules {
		var targets []nftTarget
		var allow, deny []netip.Prefix
		if family == "ip" {
			if r.listenIP.IsValid() && r.listenIP.Is6() {
				continue
			}
			targets, allow, deny = r.v4Targets, r.allow4, r.deny4
		} else {
			if r.listenIP.IsValid() && r.listenIP.Is4() {
				continue
			}
			targets, allow, deny = r.v6Targets, r.allow6, r.deny6
		}
		if len(targets) == 0 {
			continue
		}
		any = true
		laddr := ""
		if r.listenIP.IsValid() && !r.listenIP.IsUnspecified() {
			laddr = family + " daddr " + r.listenIP.String() + " "
		}
		dportSpec := strconv.Itoa(r.listenPort)
		if r.portCount > 1 {
			dportSpec = fmt.Sprintf("%d-%d", r.listenPort, r.listenPort+r.portCount-1)
		}
		for _, proto := range r.protos {
			if len(deny) > 0 {
				fmt.Fprintf(&pre, "  %s%s dport %s %s saddr { %s } drop\n", laddr, proto, dportSpec, family, joinNftPrefixes(deny))
			}
			if r.hasAllow {
				if len(allow) == 0 {
					fmt.Fprintf(&pre, "  %s%s dport %s drop\n", laddr, proto, dportSpec)
					continue
				}
				fmt.Fprintf(&pre, "  %s%s dport %s %s saddr != { %s } drop\n", laddr, proto, dportSpec, family, joinNftPrefixes(allow))
			}
			if r.portCount == 1 {
				if len(targets) == 1 {
					dst := fmtNftTarget(family, targets[0].ip, strconv.Itoa(targets[0].port))
					fmt.Fprintf(&pre, "  %s%s dport %s dnat %s to %s\n", laddr, proto, dportSpec, family, dst)
				} else {
					elems := make([]string, len(targets))
					for i, tg := range targets {
						elems[i] = fmt.Sprintf("%d : %s", i, fmtNftTarget(family, tg.ip, strconv.Itoa(tg.port)))
					}
					fmt.Fprintf(&pre, "  %s%s dport %s dnat %s to numgen inc mod %d map { %s }\n",
						laddr, proto, dportSpec, family, len(targets), strings.Join(elems, ", "))
				}
			} else if sameTargetPorts(targets, r.listenPort) {
				if len(targets) == 1 {
					fmt.Fprintf(&pre, "  %s%s dport %s dnat %s to %s\n", laddr, proto, dportSpec, family, targets[0].ip.String())
				} else {
					elems := make([]string, len(targets))
					for i, tg := range targets {
						elems[i] = fmt.Sprintf("%d : %s", i, tg.ip.String())
					}
					fmt.Fprintf(&pre, "  %s%s dport %s dnat %s to numgen inc mod %d map { %s }\n",
						laddr, proto, dportSpec, family, len(targets), strings.Join(elems, ", "))
				}
			} else if len(targets) == 1 {
				tRange := fmt.Sprintf("%d-%d", targets[0].port, targets[0].port+r.portCount-1)
				dst := fmtNftTarget(family, targets[0].ip, tRange)
				fmt.Fprintf(&pre, "  %s%s dport %s dnat %s to %s\n", laddr, proto, dportSpec, family, dst)
			} else {
				for off := 0; off < r.portCount; off++ {
					elems := make([]string, len(targets))
					for i, tg := range targets {
						elems[i] = fmt.Sprintf("%d : %s", i, fmtNftTarget(family, tg.ip, strconv.Itoa(tg.port+off)))
					}
					fmt.Fprintf(&pre, "  %s%s dport %d dnat %s to numgen inc mod %d map { %s }\n",
						laddr, proto, r.listenPort+off, family, len(targets), strings.Join(elems, ", "))
				}
			}
			for _, tg := range targets {
				tPortSpec := strconv.Itoa(tg.port)
				if r.portCount > 1 {
					tPortSpec = fmt.Sprintf("%d-%d", tg.port, tg.port+r.portCount-1)
				}
				line := fmt.Sprintf("  %s daddr %s %s dport %s masquerade\n", family, tg.ip.String(), proto, tPortSpec)
				if !seenMasq[line] {
					seenMasq[line] = true
					post.WriteString(line)
				}
			}
		}
	}
	if !any {
		return ""
	}
	return fmt.Sprintf("table %[1]s mahiru_fwd\ndelete table %[1]s mahiru_fwd\ntable %[1]s mahiru_fwd {\n chain prerouting {\n  type nat hook prerouting priority dstnat; policy accept;\n%[2]s }\n chain postrouting {\n  type nat hook postrouting priority srcnat; policy accept;\n%[3]s }\n}\n",
		family, pre.String(), post.String())
}

// buildNftForwardScripts validates rules and returns separate ip and ip6
// nftables scripts ("" when a family has no targets).
func buildNftForwardScripts(rules []agentproto.ForwardRule) (ip4, ip6 string, err error) {
	if len(rules) == 0 {
		return "", "", nil
	}
	parsed, err := parseNftRules(rules)
	if err != nil {
		return "", "", err
	}
	return renderNftFamily("ip", parsed), renderNftFamily("ip6", parsed), nil
}

// buildNftForwardScript validates rules and builds the combined nftables
// DNAT/masquerade script across IPv4 and IPv6 families.
func buildNftForwardScript(rules []agentproto.ForwardRule) (string, error) {
	ip4, ip6, err := buildNftForwardScripts(rules)
	if err != nil {
		return "", err
	}
	return ip4 + ip6, nil
}

func validatePortHops(hops []agentproto.PortHop) error {
	for _, h := range hops {
		if h.FromPort < 1 || h.ToPort > 65535 || h.FromPort > h.ToPort {
			return fmt.Errorf("port hop %s: invalid port range %d-%d", h.ID, h.FromPort, h.ToPort)
		}
		if h.Target < 1 || h.Target > 65535 {
			return fmt.Errorf("port hop %s: invalid target port %d", h.ID, h.Target)
		}
		if h.Network != "" && h.Network != "udp" {
			return errors.New("port hop only supports udp")
		}
	}
	return nil
}
