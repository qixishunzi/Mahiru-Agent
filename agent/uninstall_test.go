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
	for _, step := range []string{"systemctl disable --now mahiru-agent", "rc-update del mahiru-agent", `rm -rf "$DATA"`, `rm -f "$BIN"`, `rm -f "$0"`, `split($2,a,"@")`} {
		if !strings.Contains(s, step) {
			t.Errorf("script misses %q", step)
		}
	}
}

func TestWriteUninstallScriptFallbackAndSelfDelete(t *testing.T) {
	sharedDir := filepath.Join(t.TempDir(), "run")
	if err := os.MkdirAll(sharedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	missingDir := filepath.Join(t.TempDir(), "does-not-exist", "nested")
	fallbackDir := t.TempDir()

	body := uninstallScript("/usr/local/bin/mahiru-agent", "/etc/mahiru/agent.json", "/var/lib/mahiru-agent")
	p, err := writeUninstallScript(body, missingDir, sharedDir, fallbackDir)
	if err != nil {
		t.Fatalf("writeUninstallScript failed: %v", err)
	}
	defer os.Remove(p)
	if filepath.Dir(p) != sharedDir {
		t.Fatalf("script placed in %q, want %q", filepath.Dir(p), sharedDir)
	}
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != body || !strings.Contains(string(got), `rm -f "$0"`) {
		t.Fatalf("unexpected script content:\n%s", got)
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
