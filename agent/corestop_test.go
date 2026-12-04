package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/qixishunzi/Mahiru-Agent/agent/xrayrt"
	"github.com/qixishunzi/Mahiru-Agent/agentproto"
	"github.com/qixishunzi/Mahiru-Agent/forward/engine"
)

func TestCoreStopPersists(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	bundle := func(rev int64, level string) *agentproto.Bundle {
		b := &agentproto.Bundle{Revision: rev, Cores: []agentproto.CoreConfig{{InstanceID: "ci1", Kind: "xray",
			Config: json.RawMessage(`{"log":{"loglevel":"` + level + `"},"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)}}}
		b.Digest = b.ComputeDigest()
		return b
	}
	xr := xrayrt.New()
	defer xr.Stop()
	fwd := engine.New()
	defer fwd.Close()
	a := NewApplier(dir, xr, fwd, nil, nil)
	if rep := a.Apply(ctx, bundle(1, "warning")); rep.Status != agentproto.StatusApplied {
		t.Fatalf("apply: %+v", rep)
	}
	if !xr.Status().Running {
		t.Fatal("xray must run")
	}
	if err := a.StopCore(); err != nil {
		t.Fatal(err)
	}
	// a new configuration is taken but Xray stays stopped
	if rep := a.Apply(ctx, bundle(2, "error")); rep.Status != agentproto.StatusApplied {
		t.Fatalf("apply while stopped: %+v", rep)
	}
	if xr.Status().Running {
		t.Fatal("xray must stay stopped after a new configuration")
	}
	// and after the agent restarts
	b := NewApplier(dir, xr, fwd, nil, nil)
	if err := b.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	if xr.Status().Running || !b.CoreStopped() {
		t.Fatal("xray must stay stopped after an agent restart")
	}
	if err := b.StartCore(ctx); err != nil {
		t.Fatal(err)
	}
	if !xr.Status().Running || b.CoreStopped() {
		t.Fatal("start must run xray again")
	}
	if NewApplier(dir, xr, fwd, nil, nil).CoreStopped() {
		t.Fatal("start must clear the stop")
	}
}
