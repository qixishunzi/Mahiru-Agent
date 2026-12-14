package agent

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

var reManagedWGIface = regexp.MustCompile(`^mh[a-zA-Z0-9_-]{0,13}$`)

type wgPlan struct {
	iface        agentproto.WGInterface
	manageRoutes bool
	tableArg     string // "" = main table, else positive table number
	routes       []netip.Prefix
}

func parseWGPrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if pfx, err := netip.ParsePrefix(s); err == nil {
		if !pfx.IsValid() || pfx.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid prefix %q", raw)
		}
		return pfx.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid address or prefix %q", raw)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func planWireGuardInterfaces(ifs []agentproto.WGInterface) ([]wgPlan, error) {
	plans := make([]wgPlan, 0, len(ifs))
	seenNames := map[string]bool{}
	for _, w := range ifs {
		if !strings.HasPrefix(w.Name, "mh") || !reManagedWGIface.MatchString(w.Name) {
			return nil, fmt.Errorf("interface %q: managed WireGuard interfaces must be named mh* (at most 15 chars)", w.Name)
		}
		if seenNames[w.Name] {
			return nil, fmt.Errorf("interface %s: duplicate WireGuard interface", w.Name)
		}
		seenNames[w.Name] = true
		for _, a := range w.Addresses {
			s := strings.TrimSpace(a)
			if pfx, err := netip.ParsePrefix(s); err == nil {
				if !pfx.IsValid() || pfx.Addr().Zone() != "" {
					return nil, fmt.Errorf("interface %s: invalid address %q", w.Name, a)
				}
				continue
			}
			if addr, err := netip.ParseAddr(s); err != nil || !addr.IsValid() || addr.Zone() != "" {
				return nil, fmt.Errorf("interface %s: invalid address %q", w.Name, a)
			}
		}
		p := wgPlan{iface: w}
		tbl := strings.TrimSpace(w.Table)
		switch tbl {
		case "off":
			p.manageRoutes = false
		case "", "0", "254", "main", "auto":
			p.manageRoutes = true
			p.tableArg = ""
		default:
			n, err := strconv.Atoi(tbl)
			if err != nil || n <= 0 || n == 253 || n == 254 || n == 255 {
				return nil, fmt.Errorf("interface %s: invalid routing table %q", w.Name, w.Table)
			}
			p.manageRoutes = true
			p.tableArg = strconv.Itoa(n)
		}
		seenRoutes := map[netip.Prefix]bool{}
		for _, peer := range w.Peers {
			for _, cidr := range peer.AllowedIPs {
				pfx, err := parseWGPrefix(cidr)
				if err != nil {
					return nil, fmt.Errorf("interface %s: invalid AllowedIPs %q: %w", w.Name, cidr, err)
				}
				// Reject default and split-default routes (/0 and /1) in the main
				// routing table so SSH and agent-panel connectivity cannot be hijacked.
				if p.manageRoutes && p.tableArg == "" && pfx.Bits() <= 1 {
					return nil, fmt.Errorf("interface %s: default or split-default route %s (/%d) is refused in the main routing table", w.Name, pfx, pfx.Bits())
				}
				if !seenRoutes[pfx] {
					seenRoutes[pfx] = true
					p.routes = append(p.routes, pfx)
				}
			}
		}
		plans = append(plans, p)
	}
	return plans, nil
}

// parseManagedLinks extracts managed mh* interface names from `ip -o link show`
// output, stripping any `@...` peer/tunnel suffix (e.g. `mh0@NONE` -> `mh0`).
func parseManagedLinks(ipOutput string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(ipOutput, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 2 {
			continue
		}
		rawName := strings.TrimSpace(parts[1])
		name, _, _ := strings.Cut(rawName, "@")
		if strings.HasPrefix(name, "mh") && reManagedWGIface.MatchString(name) && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}
