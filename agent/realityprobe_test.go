package agent

import (
	"context"
	"testing"
)

// Only domain names (optionally with a port) are probed: the task is not a
// generic connector.
func TestRealityProbeValidatesTargets(t *testing.T) {
	for _, bad := range []any{
		[]any{},
		[]any{"127.0.0.1"},
		[]any{"-rf.example.com"},
		[]any{"example.com:99999"},
		[]any{"exa mple.com"},
		[]any{"localhost"},
	} {
		if _, err := realityProbe(context.Background(), map[string]any{"targets": bad}); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	// a name that cannot resolve is reported, not fatal
	out, err := realityProbe(context.Background(), map[string]any{"targets": []any{"no-such-host.invalid"}})
	if err != nil {
		t.Fatal(err)
	}
	r := out["results"].([]any)[0].(RealityProbeResult)
	if r.OK || r.Error == "" || r.Port != 443 {
		t.Fatalf("unresolvable: %+v", r)
	}
}
