//go:build linux

package agent

import (
	"bufio"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

func readFile(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

func charsToString(ca [65]int8) string {
	b := make([]byte, 0, len(ca))
	for _, c := range ca {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

// HostInfo collects static host information.
func HostInfo() agentproto.HostInfo {
	h := agentproto.HostInfo{Arch: runtime.GOARCH, CPUCores: runtime.NumCPU()}
	h.Hostname, _ = os.Hostname()
	for _, line := range strings.Split(readFile("/etc/os-release"), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			h.OS = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	var u syscall.Utsname
	if syscall.Uname(&u) == nil {
		h.Kernel = charsToString(u.Release)
	}
	for _, line := range strings.Split(readFile("/proc/cpuinfo"), "\n") {
		if strings.HasPrefix(line, "model name") || strings.HasPrefix(line, "Model") {
			if i := strings.IndexByte(line, ':'); i > 0 {
				h.CPUModel = strings.TrimSpace(line[i+1:])
				break
			}
		}
	}
	mem := meminfo()
	h.MemTotal = mem["MemTotal"]
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		h.DiskTotal = int64(st.Blocks) * int64(st.Bsize)
	}
	for _, line := range strings.Split(readFile("/proc/stat"), "\n") {
		if strings.HasPrefix(line, "btime ") {
			if v, err := strconv.ParseInt(strings.TrimSpace(line[6:]), 10, 64); err == nil {
				h.BootTime = time.Unix(v, 0).UTC()
			}
		}
	}
	h.MachineID = strings.TrimSpace(readFile("/etc/machine-id"))
	h.Interfaces = interfaces(nil, 0)
	return h
}

func meminfo() map[string]int64 {
	out := map[string]int64{}
	for _, line := range strings.Split(readFile("/proc/meminfo"), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 {
			v, _ := strconv.ParseInt(f[1], 10, 64)
			out[strings.TrimSuffix(f[0], ":")] = v * 1024
		}
	}
	return out
}

func netdev() map[string][2]uint64 {
	out := map[string][2]uint64{}
	sc := bufio.NewScanner(strings.NewReader(readFile("/proc/net/dev")))
	for sc.Scan() {
		line := sc.Text()
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue
		}
		name := strings.TrimSpace(line[:i])
		f := strings.Fields(line[i+1:])
		if len(f) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(f[0], 10, 64)
		tx, _ := strconv.ParseUint(f[8], 10, 64)
		out[name] = [2]uint64{rx, tx}
	}
	return out
}

func interfaces(prev map[string][2]uint64, elapsed float64) []agentproto.Interface {
	ifs, _ := net.Interfaces()
	cnt := netdev()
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
		if c, ok := cnt[it.Name]; ok {
			e.RxBytes, e.TxBytes = c[0], c[1]
			if p, ok := prev[it.Name]; ok && elapsed > 0 && c[0] >= p[0] && c[1] >= p[1] {
				e.RxRate = int64(float64(c[0]-p[0]) / elapsed)
				e.TxRate = int64(float64(c[1]-p[1]) / elapsed)
			}
		}
		out = append(out, e)
	}
	return out
}

func countLines(p string) int {
	s := readFile(p)
	if s == "" {
		return 0
	}
	return strings.Count(s, "\n") - 1
}

// Sampler computes rates between samples.
type Sampler struct {
	mu       sync.Mutex
	prevIdle uint64
	prevAll  uint64
	prevNet  map[string][2]uint64
	prevAt   time.Time
}

func cpuTimes() (idle, all uint64) {
	line := strings.SplitN(readFile("/proc/stat"), "\n", 2)[0]
	f := strings.Fields(line)
	for i, s := range f[1:] {
		v, _ := strconv.ParseUint(s, 10, 64)
		all += v
		if i == 3 || i == 4 { // idle + iowait
			idle += v
		}
	}
	return
}

// Sample returns current metrics and interface snapshots.
func (s *Sampler) Sample() (agentproto.Metrics, []agentproto.Interface) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	var m agentproto.Metrics
	idle, all := cpuTimes()
	if s.prevAll > 0 && all > s.prevAll {
		m.CPU = 100 * (1 - float64(idle-s.prevIdle)/float64(all-s.prevAll))
	}
	s.prevIdle, s.prevAll = idle, all
	if f := strings.Fields(readFile("/proc/loadavg")); len(f) >= 3 {
		m.Load1, _ = strconv.ParseFloat(f[0], 64)
		m.Load5, _ = strconv.ParseFloat(f[1], 64)
		m.Load15, _ = strconv.ParseFloat(f[2], 64)
	}
	mem := meminfo()
	m.MemTotal = mem["MemTotal"]
	m.MemUsed = mem["MemTotal"] - mem["MemAvailable"]
	m.SwapTotal = mem["SwapTotal"]
	m.SwapUsed = mem["SwapTotal"] - mem["SwapFree"]
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		m.DiskTotal = int64(st.Blocks) * int64(st.Bsize)
		m.DiskUsed = m.DiskTotal - int64(st.Bavail)*int64(st.Bsize)
	}
	el := now.Sub(s.prevAt).Seconds()
	if s.prevAt.IsZero() {
		el = 0
	}
	ifs := interfaces(s.prevNet, el)
	s.prevNet = netdev()
	s.prevAt = now
	for _, it := range ifs {
		m.NetRxRate += it.RxRate
		m.NetTxRate += it.TxRate
	}
	m.TCPConns = countLines("/proc/net/tcp") + countLines("/proc/net/tcp6")
	m.UDPConns = countLines("/proc/net/udp") + countLines("/proc/net/udp6")
	if f := strings.Fields(readFile("/proc/uptime")); len(f) > 0 {
		v, _ := strconv.ParseFloat(f[0], 64)
		m.Uptime = int64(v)
	}
	return m, ifs
}

// IfaceCounters returns cumulative counters (for traffic deltas).
func IfaceCounters() map[string][2]uint64 { return netdev() }

// UDPPortOpen reports whether a UDP port is bound (from /proc/net/udp*).
func UDPPortOpen(port int) bool {
	hex := strings.ToUpper(strconv.FormatInt(int64(port), 16))
	for len(hex) < 4 {
		hex = "0" + hex
	}
	for _, p := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		for _, line := range strings.Split(readFile(p), "\n") {
			f := strings.Fields(line)
			if len(f) > 1 && strings.HasSuffix(f[1], ":"+hex) {
				return true
			}
		}
	}
	return false
}
