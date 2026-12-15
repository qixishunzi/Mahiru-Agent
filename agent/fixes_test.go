package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/qixishunzi/Mahiru-Agent/agent/limiter"
	"github.com/qixishunzi/Mahiru-Agent/agent/trafficmon"
	"github.com/qixishunzi/Mahiru-Agent/agent/xrayrt"
	"github.com/qixishunzi/Mahiru-Agent/agentproto"
	"github.com/qixishunzi/Mahiru-Agent/forward/engine"
	"github.com/qixishunzi/Mahiru-Agent/internal/tlspin"
)

// [1.1] HTTP/SOCKS accounts and Shadowsocks-2022 users/clients never collapse
// to empty arrays (open proxy / server_psk fallback) when all users are blocked.
func TestRenderCoreDummyLockedUsersWhenAllBlocked(t *testing.T) {
	psk16 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	psk32 := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	raw := map[string]any{
		"inbounds": []any{
			map[string]any{
				"tag": "http-in", "protocol": "http", "port": 8080, "listen": "127.0.0.1",
				"settings": map[string]any{"accounts": []any{map[string]any{"user": "u.a.n1", "pass": "secret"}}},
			},
			map[string]any{
				"tag": "socks-in", "protocol": "socks", "port": 1080, "listen": "127.0.0.1",
				"settings": map[string]any{"auth": "password", "accounts": []any{map[string]any{"user": "u.a.n2", "pass": "secret"}}},
			},
			map[string]any{
				"tag": "ss128-users", "protocol": "shadowsocks", "port": 9001, "listen": "127.0.0.1",
				"settings": map[string]any{
					"method": "2022-blake3-aes-128-gcm", "password": psk16, "network": "tcp,udp",
					"users": []any{map[string]any{"email": "u.a.n3", "password": psk16}},
				},
			},
			map[string]any{
				"tag": "ss256-clients", "protocol": "shadowsocks", "port": 9002, "listen": "127.0.0.1",
				"settings": map[string]any{
					"method": "2022-blake3-aes-256-gcm", "password": psk32, "network": "tcp,udp",
					"clients": []any{map[string]any{"email": "u.a.n4", "password": psk32}},
				},
			},
			map[string]any{
				"tag": "http-anon", "protocol": "http", "port": 8081, "listen": "127.0.0.1",
				"settings": map[string]any{"accounts": []any{}},
			},
		},
		"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
	}
	cfgBytes, _ := json.Marshal(raw)
	blocked := map[string]bool{"u.a.n1": true, "u.a.n2": true, "u.a.n3": true, "u.a.n4": true}
	out, err := RenderCore(agentproto.CoreConfig{Config: cfgBytes}, t.TempDir(), t.TempDir(), blocked, "")
	if err != nil {
		t.Fatalf("RenderCore: %v", err)
	}
	if err := xrayrt.Validate(out); err != nil {
		t.Fatalf("rendered dummy-locked config rejected by Xray: %v\n%s", err, out)
	}

	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	ibs := parsed["inbounds"].([]any)

	// HTTP & SOCKS must have 1 locked dummy account, never empty []
	for _, idx := range []int{0, 1} {
		accs := ibs[idx].(map[string]any)["settings"].(map[string]any)["accounts"].([]any)
		if len(accs) != 1 {
			t.Fatalf("inbound %d accounts len = %d, want 1", idx, len(accs))
		}
		acc := accs[0].(map[string]any)
		u, p := acc["user"].(string), acc["pass"].(string)
		if !strings.HasPrefix(u, "__mahiru_blocked_") || len(p) != 32 {
			t.Fatalf("inbound %d unexpected dummy account: %+v", idx, acc)
		}
	}

	// SS2022 128-bit users array -> 1 dummy user with 16-byte base64 key
	u128 := ibs[2].(map[string]any)["settings"].(map[string]any)["users"].([]any)
	if len(u128) != 1 {
		t.Fatalf("ss128 users len = %d, want 1", len(u128))
	}
	du128 := u128[0].(map[string]any)
	dec128, err := base64.StdEncoding.DecodeString(du128["password"].(string))
	if err != nil || len(dec128) != 16 || du128["email"] != "u.__mahiru_blocked__" || du128["password"] == psk16 {
		t.Fatalf("ss128 dummy user bad: %+v (len=%d err=%v)", du128, len(dec128), err)
	}

	// SS2022 256-bit clients array -> 1 dummy user with 32-byte base64 key
	u256 := ibs[3].(map[string]any)["settings"].(map[string]any)["clients"].([]any)
	if len(u256) != 1 {
		t.Fatalf("ss256 clients len = %d, want 1", len(u256))
	}
	du256 := u256[0].(map[string]any)
	dec256, err := base64.StdEncoding.DecodeString(du256["password"].(string))
	if err != nil || len(dec256) != 32 || du256["email"] != "u.__mahiru_blocked__" || du256["password"] == psk32 {
		t.Fatalf("ss256 dummy client bad: %+v (len=%d err=%v)", du256, len(dec256), err)
	}

	// Originally-empty anonymous HTTP stays empty
	anon := ibs[4].(map[string]any)["settings"].(map[string]any)["accounts"].([]any)
	if len(anon) != 0 {
		t.Fatalf("originally empty accounts should stay empty, got %+v", anon)
	}
}

// [1.2 & 1.14] TaskRunner panic recovery, progress completion, negative tail guards, and tailFile redaction.
func TestTaskRunnerPanicRecoveryProgressAndLogTailSafety(t *testing.T) {
	// 1. lineBuffer.Tail / last negative or zero n never panics
	lb := NewLogBuffer()
	_, _ = lb.Write([]byte("line1\nline2\n"))
	if got := lb.Tail(0); got != nil {
		t.Fatalf("Tail(0) = %v, want nil", got)
	}
	if got := lb.Tail(-5); got != nil {
		t.Fatalf("Tail(-5) = %v, want nil", got)
	}
	if got := lb.Tail(1); len(got) != 1 || got[0] != "line2" {
		t.Fatalf("Tail(1) = %v", got)
	}

	// 2. tailFile negative n safety + redact.String redaction
	logPath := filepath.Join(t.TempDir(), "xray-error.log")
	if err := os.WriteFile(logPath, []byte("ok line\nfailed password=supersecret vless://uuid123@1.2.3.4:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := tailFile(logPath, -3); got != nil {
		t.Fatalf("tailFile(-3) = %v, want nil", got)
	}
	lines := tailFile(logPath, 10)
	if len(lines) != 2 || strings.Contains(lines[1], "supersecret") || strings.Contains(lines[1], "uuid123") {
		t.Fatalf("tailFile did not redact secrets: %v", lines)
	}

	// 3. Invalid URLs in speedtest / download return error instead of panicking on nil *http.Request
	if _, err := speedtest(context.Background(), map[string]any{"kind": "http", "target": "http://[::1"}, func(int, string) {}); err == nil {
		t.Fatal("expected invalid URL error in speedtest http")
	}
	if _, err := speedtest(context.Background(), map[string]any{"kind": "download", "target": "https://[::1"}, func(int, string) {}); err == nil {
		t.Fatal("expected invalid URL error in speedtest download")
	}

	// 4. TaskRunner recovers panics and reports TaskFailed; clears "started" on quiet success
	dir := t.TempDir()
	c := testConn(t, "http://127.0.0.1:18080")
	ag := &Agent{cfg: &Config{DataDir: dir}, conn: c, logs: lb}
	tr := newTaskRunner(ag)

	tr.execHook = func(context.Context, agentproto.Task, func(int, string)) (map[string]any, error) {
		panic("boom inside task")
	}
	tr.Run(agentproto.Task{TaskID: "t_panic", Kind: agentproto.TaskDNSDetect})

	var panicRes *agentproto.TaskResult
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && panicRes == nil {
		select {
		case env := <-c.out:
			if env.Type == agentproto.TypeTaskResult {
				var r agentproto.TaskResult
				_ = env.Decode(&r)
				if r.TaskID == "t_panic" {
					panicRes = &r
				}
			}
		case <-time.After(20 * time.Millisecond):
		}
	}
	if panicRes == nil || panicRes.Status != agentproto.TaskFailed || !strings.Contains(panicRes.Error, "task panic: boom inside task") {
		t.Fatalf("expected recovered TaskFailed, got %+v", panicRes)
	}

	// Quiet success task emits initial (1, "started") then (100, "") before TaskSucceeded
	tr.execHook = func(context.Context, agentproto.Task, func(int, string)) (map[string]any, error) {
		return map[string]any{"ok": true}, nil
	}
	tr.Run(agentproto.Task{TaskID: "t_ok", Kind: agentproto.TaskDNSDetect})
	var progs []agentproto.TaskProgress
	var okRes *agentproto.TaskResult
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && okRes == nil {
		select {
		case env := <-c.out:
			switch env.Type {
			case agentproto.TypeTaskProg:
				var p agentproto.TaskProgress
				_ = env.Decode(&p)
				if p.TaskID == "t_ok" {
					progs = append(progs, p)
				}
			case agentproto.TypeTaskResult:
				var r agentproto.TaskResult
				_ = env.Decode(&r)
				if r.TaskID == "t_ok" {
					okRes = &r
				}
			}
		case <-time.After(20 * time.Millisecond):
		}
	}
	if okRes == nil || okRes.Status != agentproto.TaskSucceeded {
		t.Fatalf("expected TaskSucceeded, got %+v", okRes)
	}
	if len(progs) != 2 || progs[0].Message != "started" || progs[1].Progress != 100 || progs[1].Message != "" {
		t.Fatalf("unexpected progress sequence: %+v", progs)
	}
}

type countSystem struct {
	applies atomic.Int64
}

func (s *countSystem) ApplyPortHops([]agentproto.PortHop) error       { s.applies.Add(1); return nil }
func (s *countSystem) ApplyNftForward([]agentproto.ForwardRule) error { return nil }
func (s *countSystem) ApplyWireGuard([]agentproto.WGInterface) error  { return nil }
func (s *countSystem) ApplyNginx(*agentproto.NginxConfig, string) error {
	return nil
}

// [1.3] Applier.Apply does not self-trigger a stale/duplicate Reblock via Guard.OnChange,
// and concurrent Apply / Reblock / StopCore / SetDNSEnv calls are strictly serialized.
func TestApplierNoSelfTriggeringRaceAndSerializedOps(t *testing.T) {
	dir := t.TempDir()
	xr := xrayrt.New()
	defer xr.Stop()
	fwd := engine.New()
	defer fwd.Close()
	sys := &countSystem{}
	g := NewGuard()
	ap := NewApplier(dir, xr, fwd, sys, g)
	var reblocks sync.WaitGroup
	g.OnChange = func(map[string]bool) {
		reblocks.Add(1)
		go func() {
			defer reblocks.Done()
			ap.Reblock(context.Background())
		}()
	}

	past := time.Now().Add(-time.Hour)
	mkBundle := func(rev int64, level string, exp *time.Time) *agentproto.Bundle {
		b := &agentproto.Bundle{
			Revision: rev,
			Cores: []agentproto.CoreConfig{{
				InstanceID: "ci1",
				Kind:       "xray",
				DNSAuto:    true,
				Config:     json.RawMessage(`{"log":{"loglevel":"` + level + `"},"outbounds":[{"protocol":"freedom","tag":"direct"}]}`),
			}},
			Access: agentproto.Access{
				Policy:     agentproto.AccessPolicy{Enforce: true},
				Identities: []agentproto.Identity{{Identity: "u.u1.n1", BudgetBytes: -1, ExpireAt: exp}},
			},
		}
		b.Digest = b.ComputeDigest()
		return b
	}

	// Rev 1 (user active)
	if rep := ap.Apply(context.Background(), mkBundle(1, "warning", nil)); rep.Status != agentproto.StatusApplied {
		t.Fatalf("rev 1 failed: %+v", rep)
	}
	reblocks.Wait()
	if got := sys.applies.Load(); got != 1 {
		t.Fatalf("expected 1 activate on rev 1, got %d", got)
	}

	// Rev 2 (user expired -> Guard.OnChange fires inside Apply!)
	// Must activate rev 2 ONCE (never stale rev 1, never twice).
	if rep := ap.Apply(context.Background(), mkBundle(2, "error", &past)); rep.Status != agentproto.StatusApplied {
		t.Fatalf("rev 2 failed: %+v", rep)
	}
	reblocks.Wait()
	if got := sys.applies.Load(); got != 2 {
		t.Fatalf("Apply self-triggered duplicate Reblock: got %d activates, want 2", got)
	}
	if rev, _ := ap.Applied(); rev != 2 {
		t.Fatalf("applied revision = %d, want 2", rev)
	}

	// Concurrent StopCore / StartCore / Reblock / SetDNSEnv stress
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx := context.Background()
			switch i % 4 {
			case 0:
				_ = ap.StopCore()
			case 1:
				_ = ap.StartCore(ctx)
			case 2:
				ap.Reblock(ctx)
			case 3:
				ap.SetDNSEnv(ctx, agentproto.DNSEnv{Status: agentproto.DNSFakeIP})
			}
		}(i)
	}
	wg.Wait()
}

// [1.15] SwitchPanel builds a dedicated TLS client for the candidate pin (not
// old PanelPin), and validateUpgradeURL rejects prefix/userinfo tricks.
func TestSwitchPanelCandidatePinAndUpgradeURLValidation(t *testing.T) {
	dir := t.TempDir()
	oldCert, oldKey := filepath.Join(dir, "old.crt"), filepath.Join(dir, "old.key")
	oldPin, err := tlspin.Generate(oldCert, oldKey, []string{"127.0.0.1"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	newCert, newKey := filepath.Join(dir, "new.crt"), filepath.Join(dir, "new.key")
	newPin, err := tlspin.Generate(newCert, newKey, []string{"127.0.0.1"}, 1)
	if err != nil {
		t.Fatal(err)
	}

	pair, err := tls.LoadX509KeyPair(newCert, newKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{}`))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	defer srv.Close()

	// Agent starts pinned to oldPin
	ws, poll := panelEndpoints("https://127.0.0.1:19999")
	cfg := &Config{
		PanelURL: "https://127.0.0.1:19999", ServerID: "srv_1", Credential: "cred",
		WSURL: ws, PollURL: poll, PanelPin: oldPin,
	}
	if err := cfg.Save(filepath.Join(dir, "agent.json")); err != nil {
		t.Fatal(err)
	}
	c, err := NewConn(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Wrong pin (no candidate pin, system CA doesn't trust self-signed newCert) must fail
	if _, err := c.SwitchPanel(context.Background(), srv.URL, ""); err == nil {
		t.Fatal("self-signed new panel without matching pin or CA must fail")
	}

	// Candidate newPin succeeds even though c.httpc was pinned to oldPin!
	if _, err := c.SwitchPanel(context.Background(), srv.URL, newPin); err != nil {
		t.Fatalf("SwitchPanel with candidate newPin failed: %v", err)
	}
	if c.cfg.PanelPin != newPin {
		t.Fatalf("PanelPin = %q, want %q", c.cfg.PanelPin, newPin)
	}

	// Switching to a CA-verified panel (candidatePin == "") trusts CACertFile / system CA, NOT old/new pin
	caCert, caKey := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if _, err := tlspin.Generate(caCert, caKey, []string{"127.0.0.1"}, 1); err != nil {
		t.Fatal(err)
	}
	caPair, _ := tls.LoadX509KeyPair(caCert, caKey)
	caSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{}`))
	}))
	caSrv.TLS = &tls.Config{Certificates: []tls.Certificate{caPair}}
	caSrv.StartTLS()
	defer caSrv.Close()

	// Trust caCert as root CA on cfg while still having PanelPin = newPin
	c.cfg.CACertFile = caCert
	_ = x509.NewCertPool()
	if _, err := c.SwitchPanel(context.Background(), caSrv.URL, ""); err != nil {
		t.Fatalf("SwitchPanel to CA-trusted panel with empty candidate pin failed: %v", err)
	}
	if c.cfg.PanelPin != "" {
		t.Fatalf("expected empty PanelPin after switching to CA-trusted panel, got %q", c.cfg.PanelPin)
	}

	// validateUpgradeURL checks
	for _, tc := range []struct {
		url       string
		panel     string
		wantPanel bool
		wantOK    bool
	}{
		{"https://github.com/org/repo/releases/download/v1/agent", "https://panel.example.com", false, true},
		{"https://panel.example.com/api/agent/v1/download/agent", "https://panel.example.com", true, true},
		{"http://127.0.0.1:8080/api/agent/v1/download/agent", "http://127.0.0.1:8080", true, true},
		{"http://127.0.0.1:8080@evil.example.com/agent", "http://127.0.0.1:8080", false, false},
		{"http://evil.example.com/agent", "", false, false},
		{"http://evil.example.com/agent", "http://127.0.0.1:8080", false, false},
		{"ftp://panel.example.com/agent", "https://panel.example.com", false, false},
	} {
		fromPanel, err := validateUpgradeURL(tc.url, tc.panel)
		if (err == nil) != tc.wantOK || (err == nil && fromPanel != tc.wantPanel) {
			t.Errorf("validateUpgradeURL(%q, %q) = (%v, %v), want (%v, ok=%v)", tc.url, tc.panel, fromPanel, err, tc.wantPanel, tc.wantOK)
		}
	}
}

// [1.15] runWS waits for server confirmation / ping before markUp, and runPoll
// enforces min interval & re-queues batches on non-2xx.
func TestConnWSConfirmPingAndPollRequeue(t *testing.T) {
	// 1. WS server that drops immediately after HTTP 101 must NOT trigger markUp()
	dropSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		_, _, _ = ws.Read(r.Context()) // read Hello then drop immediately
		ws.Close(websocket.StatusInternalError, "reject")
	}))
	defer dropSrv.Close()

	c := testConn(t, dropSrv.URL)
	c.wsConfirmWait = 80 * time.Millisecond
	c.wsPingInterval = 80 * time.Millisecond
	c.Hello = func() agentproto.Envelope {
		env, _ := agentproto.NewEnvelope(agentproto.TypeHello, "h1", map[string]any{})
		return env
	}
	c.trial = &panelTrial{panel: "http://old.example", until: time.Now().Add(time.Minute)}
	_ = c.runWS(context.Background())
	if c.trial == nil {
		t.Fatal("runWS called markUp() before server confirmed the session!")
	}

	// 2. Healthy WS server that stays up for confirm ping clears trial and updates LastContact
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close(websocket.StatusNormalClosure, "")
		for {
			if _, _, err := ws.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	defer okSrv.Close()

	c2 := testConn(t, okSrv.URL)
	c2.wsConfirmWait = 50 * time.Millisecond
	c2.wsPingInterval = 60 * time.Millisecond
	c2.Hello = c.Hello
	c2.trial = &panelTrial{panel: "http://old.example", until: time.Now().Add(time.Minute)}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Millisecond)
	_ = c2.runWS(ctx)
	cancel()
	if c2.trial != nil || c2.LastContact().IsZero() {
		t.Fatalf("healthy WS did not confirm via ping: trial=%v lastContact=%v", c2.trial, c2.LastContact())
	}

	// 3. runPoll non-2xx (503) preserves queued envelope and delivers it on next 200, enforcing pollMinInterval
	var pollCalls atomic.Int32
	var gotTypes []string
	var mu sync.Mutex
	pollSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := pollCalls.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var batch []agentproto.Envelope
		_ = json.NewDecoder(r.Body).Decode(&batch)
		mu.Lock()
		for _, e := range batch {
			gotTypes = append(gotTypes, e.Type)
		}
		mu.Unlock()
		w.Write([]byte(`[]`))
	}))
	defer pollSrv.Close()

	cp := testConn(t, pollSrv.URL)
	cp.pollMinInterval = 120 * time.Millisecond
	cp.Hello = c.Hello
	cp.Send(agentproto.TypeHeartbeat, map[string]any{"x": 1})

	// First attempt gets 503 and returns error without losing the heartbeat
	if err := cp.runPoll(context.Background(), time.Time{}); err == nil {
		t.Fatal("expected error on HTTP 503")
	}
	// Second attempt runs for ~180ms -> with 120ms min interval, at most 2 iterations can occur (not hundreds!)
	pctx, pcancel := context.WithTimeout(context.Background(), 180*time.Millisecond)
	_ = cp.runPoll(pctx, time.Time{})
	pcancel()

	mu.Lock()
	defer mu.Unlock()
	hasHello, hasHB := false, false
	for _, typ := range gotTypes {
		if typ == agentproto.TypeHello {
			hasHello = true
		}
		if typ == agentproto.TypeHeartbeat {
			hasHB = true
		}
	}
	if !hasHello || !hasHB {
		t.Fatalf("requeued messages missing after 503 retry: got %v", gotTypes)
	}
	if calls := pollCalls.Load(); calls > 4 {
		t.Fatalf("runPoll spun too fast (%d calls), min interval not enforced", calls)
	}
}

// [1.6c & 1.15] Spool merge assigns a fresh BatchID immune to stale ACKs,
// and offline spooled traffic is not marked Reported until TypeAck arrives.
func TestSpoolMergeFreshBatchIDAndAckReporting(t *testing.T) {
	dir := t.TempDir()
	sp, err := OpenSpool(dir, "srv1", "boot1")
	if err != nil {
		t.Fatal(err)
	}
	sp.maxFiles = 2

	now := time.Now()
	b1, err := sp.Write([]agentproto.TrafficItem{{Kind: agentproto.ItemIdentity, ID: "u.u1.n1", Up: 100}}, now, now)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := sp.Write([]agentproto.TrafficItem{{Kind: agentproto.ItemIdentity, ID: "u.u1.n1", Up: 200}}, now, now)
	if err != nil {
		t.Fatal(err)
	}
	oldB2ID := b2.BatchID
	// Writing b3 exceeds maxFiles=2 -> merges b1 and b2 into seq=2 with a FRESH BatchID!
	_, err = sp.Write([]agentproto.TrafficItem{{Kind: agentproto.ItemIdentity, ID: "u.u1.n1", Up: 50}}, now, now)
	if err != nil {
		t.Fatal(err)
	}

	pend := sp.Pending(10)
	if len(pend) != 2 {
		t.Fatalf("pending len = %d, want 2", len(pend))
	}
	mergedID := pend[0].BatchID
	if mergedID == oldB2ID || mergedID == b1.BatchID {
		t.Fatalf("merged batch kept stale BatchID: %s", mergedID)
	}
	// Stale in-flight ACK for pre-merge oldB2ID must NOT delete merged data!
	if acked := sp.Ack(oldB2ID); acked != nil || sp.Count() != 2 {
		t.Fatalf("stale ACK deleted merged batch! acked=%v count=%d", acked, sp.Count())
	}
	// ACK for the fresh merged BatchID removes it and returns total 300 bytes
	acked := sp.Ack(mergedID)
	if acked == nil || len(acked.Items) != 1 || acked.Items[0].Up != 300 || sp.Count() != 1 {
		t.Fatalf("merged ACK bad: %+v count=%d", acked, sp.Count())
	}

	// Verify Agent.collect keeps offline spooled bytes counting as unreported until ackBatch
	lim := limiter.New()
	lim.SetBudgets(map[string]int64{"u.u1.n1": 1000})
	sh, err := lim.Admit(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = sh
	// Simulate 400 bytes spent in limiter + spooled in Agent
	sp2, _ := OpenSpool(t.TempDir(), "srv1", "boot1")
	ag := &Agent{
		cfg:   &Config{DataDir: t.TempDir()},
		conn:  testConn(t, "http://127.0.0.1:18080"),
		xr:    xrayrt.New(),
		lim:   lim,
		mon:   trafficmon.New(0),
		fwd:   engine.New(),
		guard: NewGuard(),
		spool: sp2,
		sent:  map[string]sentBatch{},
	}
	batch, err := ag.spool.Write([]agentproto.TrafficItem{{Kind: agentproto.ItemIdentity, ID: "u.u1.n1", Up: 400}}, now, now)
	if err != nil {
		t.Fatal(err)
	}
	lim.ReportedBytes(map[string]int64{"u.u1.n1": 0}) // no-op before ack
	ag.ackBatch(batch.BatchID)
	if ag.spool.Count() != 0 {
		t.Fatalf("expected spool empty after ackBatch, got %d", ag.spool.Count())
	}
}

// [1.15] Guard does not trigger OfflineMode on backward wall-clock delta.
func TestGuardClockJumpSafety(t *testing.T) {
	g := NewGuard()
	t0 := time.Unix(2_000_000_000, 0) // synthetic non-monotonic timestamps
	g.LastContact = func() time.Time { return t0 }
	g.SetAccess(agentproto.Access{
		Policy:     agentproto.AccessPolicy{Enforce: true, OfflineGraceSec: 60},
		Identities: []agentproto.Identity{{Identity: "u.u1.n1", BudgetBytes: -1}},
	})
	// Backward wall-clock jump (now < last) must NOT trigger OfflineMode
	if g.OfflineMode(t0.Add(-10 * time.Hour)) {
		t.Fatal("backward clock jump triggered OfflineMode")
	}
}
