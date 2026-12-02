package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestUninstallSafety(t *testing.T) {
	for p, want := range map[string]bool{
		"/var/lib/mahiru-agent": true, "/opt/mahiru/data": true,
		"/": false, "/var": false, "/var/lib": false, "relative/dir": false, "/root": false,
	} {
		if got := safeDir(p); got != want {
			t.Errorf("safeDir(%q) = %v, want %v", p, got, want)
		}
	}
	s := uninstallScript("/usr/local/bin/mahiru-agent", "/etc/mahiru/agent's.json", "/var/lib/mahiru-agent")
	if !strings.Contains(s, `CONF='/etc/mahiru/agent'\''s.json'`) {
		t.Fatalf("paths not quoted for sh:\n%s", s)
	}
	for _, step := range []string{"systemctl disable --now mahiru-agent", "rc-update del mahiru-agent", `rm -rf "$DATA"`, `rm -f "$BIN"`} {
		if !strings.Contains(s, step) {
			t.Errorf("script misses %q", step)
		}
	}
}

func TestCheckExecutable(t *testing.T) {
	junk := filepath.Join(t.TempDir(), "junk")
	if err := os.WriteFile(junk, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if checkExecutable(junk) == nil {
		t.Fatal("a script passed as the agent binary")
	}
	if runtime.GOOS != "linux" {
		t.Skip("the running test binary is an ELF file only on Linux")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkExecutable(self); err != nil {
		t.Fatalf("this machine's own executable rejected: %v", err)
	}
}
