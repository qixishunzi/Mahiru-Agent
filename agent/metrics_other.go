//go:build !linux

package agent

import (
	"net"
	"os"
	"runtime"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

// HostInfo collects what is portable. The agent is supported on Linux; other
// platforms are only used for development and report partial data.
func HostInfo() agentproto.HostInfo {
	h := agentproto.HostInfo{Arch: runtime.GOARCH, CPUCores: runtime.NumCPU(), OS: runtime.GOOS + " (development only)"}
	h.Hostname, _ = os.Hostname()
	h.Interfaces = interfaces()
	return h
}

func interfaces() []agentproto.Interface {
	ifs, _ := net.Interfaces()
	var out []agentproto.Interface
	for _, it := range ifs {
		if it.Flags&net.FlagLoopback != 0 {
			continue
		}
		e := agentproto.Interface{Name: it.Name, MAC: it.HardwareAddr.String(), MTU: it.MTU, Up: it.Flags&net.FlagUp != 0}
		if addrs, err := it.Addrs(); err == nil {
			for _, a := range addrs {
				e.Addresses = append(e.Addresses, a.String())
			}
		}
		out = append(out, e)
	}
	return out
}

// Sampler is a no-op on non-Linux platforms (metrics are not available).
type Sampler struct{}

// Sample returns empty metrics and interfaces.
func (s *Sampler) Sample() (agentproto.Metrics, []agentproto.Interface) {
	return agentproto.Metrics{}, interfaces()
}

// IfaceCounters is unavailable off Linux.
func IfaceCounters() map[string][2]uint64 { return nil }

// UDPPortOpen cannot be determined off Linux.
func UDPPortOpen(port int) bool { return true }
