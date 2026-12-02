package agent

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
)

func dirExists(p string) bool  { st, err := os.Stat(p); return err == nil && st.IsDir() }
func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// wireGuardWorks reports whether a WireGuard interface can be created here:
// it creates one and removes it at once (a container may have wg-tools but
// neither the module nor the right).
func wireGuardWorks() bool {
	if !have2("ip") {
		return false
	}
	const probe = "mhwgprobe"
	if exec.Command("ip", "link", "add", "dev", probe, "type", "wireguard").Run() != nil {
		return false
	}
	_ = exec.Command("ip", "link", "del", "dev", probe).Run() // best effort: it was just created
	return true
}

// containerKind is the kind of container the agent runs in (lxc, openvz,
// docker, podman…), "" on a VM or bare metal.
func containerKind() string {
	if have2("systemd-detect-virt") {
		if out, err := exec.Command("systemd-detect-virt", "-c").Output(); err == nil {
			if c := strings.TrimSpace(string(out)); c != "" && c != "none" {
				return c
			}
		}
	}
	if b, err := os.ReadFile("/proc/1/environ"); err == nil {
		for _, kv := range bytes.Split(b, []byte{0}) {
			if v, ok := strings.CutPrefix(string(kv), "container="); ok && v != "" {
				return v
			}
		}
	}
	if fileExists("/proc/vz") && !fileExists("/proc/bc") {
		return "openvz"
	}
	if fileExists("/.dockerenv") {
		return "docker"
	}
	if b, err := os.ReadFile("/proc/1/cgroup"); err == nil && bytes.Contains(b, []byte("/lxc")) {
		return "lxc"
	}
	return ""
}
