package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// uninstall removes the agent from this server (TaskAgentUninstall, sent
// when the panel deletes the server): the steps of `mahiru-node uninstall
// --purge`. A detached shell does them, a few seconds later, so this task's
// result still reaches the panel and the shell outlives the agent it stops.
func (t *TaskRunner) uninstall(ctx context.Context, progress func(int, string)) (map[string]any, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("uninstall is only supported on Linux")
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return nil, err
	}
	data := path.Clean(t.A.cfg.DataDir)
	if !safeDir(data) {
		return nil, fmt.Errorf("refusing to remove data directory %q", data)
	}
	script := uninstallScript(self, t.A.cfg.path, data)
	scriptPath, err := writeUninstallScript(script)
	if err != nil {
		return nil, err
	}
	progress(50, "uninstalling")
	var cmd *exec.Cmd
	switch {
	case have2("systemd-run"):
		// a transient unit: outside the agent service, so stopping that does not stop it
		cmd = exec.Command("systemd-run", "--no-block", "--collect", "--quiet",
			"--unit", "mahiru-agent-uninstall-"+strconv.FormatInt(time.Now().Unix(), 10), "/bin/sh", scriptPath)
	case have2("setsid"):
		cmd = exec.Command("setsid", "-f", "/bin/sh", scriptPath)
	default:
		cmd = exec.Command("/bin/sh", "-c", `nohup /bin/sh "$0" >/dev/null 2>&1 &`, scriptPath)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		os.Remove(scriptPath)
		return nil, fmt.Errorf("start uninstall: %v %s", err, strings.TrimSpace(string(out)))
	}
	return map[string]any{"uninstalling": true}, nil
}

// uninstallTempDirs lists shared tmpfs directories visible to PID 1 even when
// mahiru-agent.service runs with PrivateTmp=true (which isolates /tmp and /var/tmp).
func uninstallTempDirs() []string {
	if runtime.GOOS == "linux" {
		return []string{"/run", "/dev/shm", os.TempDir()}
	}
	return []string{os.TempDir()}
}

// writeUninstallScript writes the detached uninstall script into the first
// writable directory in dirs (defaulting to uninstallTempDirs).
func writeUninstallScript(script string, dirs ...string) (string, error) {
	if len(dirs) == 0 {
		dirs = uninstallTempDirs()
	}
	var lastErr error
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		f, err := os.CreateTemp(dir, "mahiru-uninstall-*.sh")
		if err != nil {
			lastErr = err
			continue
		}
		name := f.Name()
		if _, err := f.WriteString(script); err != nil {
			f.Close()
			os.Remove(name)
			return "", err
		}
		if err := f.Close(); err != nil {
			os.Remove(name)
			return "", err
		}
		if err := os.Chmod(name, 0o700); err != nil {
			os.Remove(name)
			return "", err
		}
		return name, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no writable directory for uninstall script")
	}
	return "", lastErr
}

// safeDir accepts a data directory that can be removed: absolute (Linux
// paths) and not a system directory.
func safeDir(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.Count(p, "/") < 2 {
		return false
	}
	switch p {
	case "/usr/local", "/var/lib", "/etc/mahiru", "/home", "/root", "/opt":
		return false
	}
	return true
}

// shq quotes a value for sh.
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func uninstallScript(bin, conf, data string) string {
	return `#!/bin/sh
# Mahiru agent uninstall (the panel deleted this server)
sleep 3
BIN=` + shq(bin) + `
CONF=` + shq(conf) + `
DATA=` + shq(data) + `
if command -v systemctl >/dev/null 2>&1 && [ -f /etc/systemd/system/mahiru-agent.service ]; then
  systemctl disable --now mahiru-agent >/dev/null 2>&1
  rm -f /etc/systemd/system/mahiru-agent.service
  systemctl daemon-reload >/dev/null 2>&1
fi
if [ -f /etc/init.d/mahiru-agent ]; then
  rc-service mahiru-agent stop >/dev/null 2>&1
  rc-update del mahiru-agent default >/dev/null 2>&1
  rm -f /etc/init.d/mahiru-agent
fi
pkill -x mahiru-agent >/dev/null 2>&1
if command -v nft >/dev/null 2>&1; then
  nft delete table inet mahiru_hop >/dev/null 2>&1
  nft delete table ip mahiru_fwd >/dev/null 2>&1
  nft delete table ip6 mahiru_fwd >/dev/null 2>&1
fi
for i in $(ip -o link show 2>/dev/null | awk -F': ' '{split($2,a,"@"); print a[1]}' | grep '^mh'); do ip link del dev "$i" >/dev/null 2>&1; done
rm -f /etc/nginx/conf.d/mahiru-*.conf /etc/nginx/mahiru-stream.d/mahiru-*.conf
if command -v nginx >/dev/null 2>&1 && nginx -t >/dev/null 2>&1; then nginx -s reload >/dev/null 2>&1; fi
rm -f "$BIN" "$BIN.previous" "$BIN.old" "$BIN.new" /usr/local/bin/mahiru-node
rm -f "$CONF"
rmdir /etc/mahiru 2>/dev/null
rm -rf "$DATA" /var/log/mahiru-agent.log /var/log/mahiru-agent.log.1
rm -f "$0"
`
}
