// Package xrayrt runs Xray-core inside the agent process.
//
// The panel still compiles a standard Xray JSON configuration; the agent
// loads it with Xray's own config builder and runs it in-process. Embedding
// (instead of supervising an external xray binary) lets the agent change
// users without restarting the core, read traffic counters directly, and
// enforce speed / connection / device limits through the dispatcher hook of
// the Mahiru Xray fork (see internal/agent/limiter).
package xrayrt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Version is the embedded Xray-core version.
func Version() string { return core.Version() }

// SetAdmitter installs the connection admission / shaping hook (process wide).
func SetAdmitter(a dispatcher.Admitter) { dispatcher.SetAdmitter(a) }

// hotProtocols manage their users through proxy.UserManager, so user changes
// on these inbounds do not need a restart.
var hotProtocols = map[string]bool{"vless": true, "vmess": true, "trojan": true, "shadowsocks": true, "hysteria": true}

// Traffic is a pair of byte counters.
type Traffic struct{ Up, Down int64 }

// Runtime owns the embedded Xray instance.
type Runtime struct {
	mu               sync.Mutex
	inst             *core.Instance
	cfg              []byte
	plan             *plan
	started          time.Time
	lastErr          string
	restarts         int
	pendingUsers     map[string]Traffic
	pendingInbounds  map[string]Traffic
	pendingOutbounds map[string]Traffic
}

// New returns an idle runtime.
func New() *Runtime { return &Runtime{} }

// build turns a JSON configuration into an Xray config.
func build(cfg []byte) (*core.Config, error) {
	var c conf.Config
	if err := json.Unmarshal(cfg, &c); err != nil {
		return nil, fmt.Errorf("parse xray config: %w", err)
	}
	pb, err := c.Build()
	if err != nil {
		return nil, fmt.Errorf("build xray config: %w", err)
	}
	return pb, nil
}

// Validate checks a configuration the way `xray run -test` does: it is built
// and every feature is constructed, but nothing is started or bound.
func Validate(cfg []byte) error {
	if _, err := parse(cfg); err != nil {
		return err
	}
	pb, err := build(cfg)
	if err != nil {
		return err
	}
	inst, err := core.New(pb)
	if err != nil {
		return fmt.Errorf("xray rejected the configuration: %w", err)
	}
	return inst.Close()
}

// Apply makes cfg the running configuration. When only the users of
// hot-capable inbounds changed they are added / removed in place and existing
// connections of other users are untouched; any other change restarts the
// instance (force always restarts, e.g. after certificate files changed). If
// a restart fails the previous configuration is started again. hot reports
// whether the change was applied without a restart.
func (r *Runtime) Apply(cfg []byte, force bool) (hot bool, err error) {
	p, err := parse(cfg)
	if err != nil {
		return false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !force && r.inst != nil && r.plan != nil && r.plan.skeleton == p.skeleton {
		if bytes.Equal(r.cfg, cfg) {
			return true, nil
		}
		if err := r.syncUsers(p); err == nil {
			r.cfg, r.plan = cfg, p
			return true, nil
		} else {
			r.lastErr = "live user update failed, restarting: " + err.Error()
		}
	}
	return false, r.restart(cfg, p)
}

func (r *Runtime) restart(cfg []byte, p *plan) error {
	pb, err := build(cfg)
	if err != nil {
		return err
	}
	prevCfg, prevPlan := r.cfg, r.plan
	if r.inst != nil {
		r.harvestLocked()
		r.inst.Close()
		r.inst = nil
	}
	inst, err := core.New(pb)
	if err == nil {
		err = inst.Start()
		if err != nil {
			inst.Close()
		}
	}
	if err != nil {
		r.lastErr = err.Error()
		if prevCfg != nil {
			if perr := r.startLocked(prevCfg, prevPlan); perr != nil {
				return fmt.Errorf("%w (restoring the previous configuration also failed: %v)", err, perr)
			}
		}
		return err
	}
	r.inst, r.cfg, r.plan, r.started, r.lastErr = inst, cfg, p, time.Now(), ""
	r.restarts++
	return nil
}

func (r *Runtime) startLocked(cfg []byte, p *plan) error {
	pb, err := build(cfg)
	if err != nil {
		return err
	}
	inst, err := core.New(pb)
	if err != nil {
		return err
	}
	if err := inst.Start(); err != nil {
		inst.Close()
		return err
	}
	r.inst, r.cfg, r.plan, r.started = inst, cfg, p, time.Now()
	return nil
}

// Stop harvests remaining traffic counters and closes the instance.
func (r *Runtime) Stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inst != nil {
		r.harvestLocked()
		r.inst.Close()
	}
	r.inst, r.cfg, r.plan = nil, nil, nil
}

// Status describes the instance.
type Status struct {
	Running  bool
	Since    time.Time
	Restarts int
	Error    string
	Users    int
}

// Status returns the current state.
func (r *Runtime) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := Status{Running: r.inst != nil, Since: r.started, Restarts: r.restarts, Error: r.lastErr}
	if r.plan != nil {
		for _, us := range r.plan.users {
			st.Users += len(us)
		}
	}
	return st
}

func (r *Runtime) harvestLocked() {
	if r.inst == nil {
		return
	}
	if r.pendingUsers == nil {
		r.pendingUsers = map[string]Traffic{}
		r.pendingInbounds = map[string]Traffic{}
		r.pendingOutbounds = map[string]Traffic{}
	}
	harvestInstance(r.inst, r.pendingUsers, r.pendingInbounds, r.pendingOutbounds)
}

func harvestInstance(inst *core.Instance, users, inbounds, outbounds map[string]Traffic) {
	if inst == nil {
		return
	}
	sm, ok := inst.GetFeature(stats.ManagerType()).(interface {
		VisitCounters(func(string, stats.Counter) bool)
	})
	if !ok {
		return
	}
	sm.VisitCounters(func(name string, c stats.Counter) bool {
		v := c.Set(0)
		if v == 0 {
			return true
		}
		kind, id, dir, ok := splitCounter(name)
		if !ok {
			return true
		}
		var m map[string]Traffic
		switch kind {
		case "user":
			m = users
		case "inbound":
			m = inbounds
		case "outbound":
			m = outbounds
		default:
			return true
		}
		t := m[id]
		if dir == "uplink" {
			t.Up += v
		} else {
			t.Down += v
		}
		m[id] = t
		return true
	})
}

// TakeStats returns and resets the traffic counters: per user (email) and per
// inbound / outbound tag (including counters harvested before restarts/stops).
func (r *Runtime) TakeStats() (users, inbounds, outbounds map[string]Traffic) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.harvestLocked()
	users, inbounds, outbounds = r.pendingUsers, r.pendingInbounds, r.pendingOutbounds
	r.pendingUsers, r.pendingInbounds, r.pendingOutbounds = nil, nil, nil
	if users == nil {
		users = map[string]Traffic{}
	}
	if inbounds == nil {
		inbounds = map[string]Traffic{}
	}
	if outbounds == nil {
		outbounds = map[string]Traffic{}
	}
	return
}

// PeekUsers reads the user traffic counters without resetting them: what
// the next TakeStats would report for each user identity.
func (r *Runtime) PeekUsers() map[string]Traffic {
	out := map[string]Traffic{}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, t := range r.pendingUsers {
		out[id] = t
	}
	if r.inst == nil {
		return out
	}
	sm, ok := r.inst.GetFeature(stats.ManagerType()).(interface {
		VisitCounters(func(string, stats.Counter) bool)
	})
	if !ok {
		return out
	}
	sm.VisitCounters(func(name string, c stats.Counter) bool {
		v := c.Value()
		if v == 0 {
			return true
		}
		kind, id, dir, ok := splitCounter(name)
		if !ok || kind != "user" {
			return true
		}
		t := out[id]
		if dir == "uplink" {
			t.Up += v
		} else {
			t.Down += v
		}
		out[id] = t
		return true
	})
	return out
}

// splitCounter parses "<kind>>>><id>>>>traffic>>><uplink|downlink>".
func splitCounter(name string) (kind, id, dir string, ok bool) {
	parts := bytes.Split([]byte(name), []byte(">>>"))
	if len(parts) != 4 || string(parts[2]) != "traffic" {
		return "", "", "", false
	}
	return string(parts[0]), string(parts[1]), string(parts[3]), true
}

// ---------------------------------------------------------------------------
// configuration plan: skeleton + hot-managed users
// ---------------------------------------------------------------------------

type plan struct {
	skeleton string
	inbounds map[string]json.RawMessage            // tag -> inbound (for building users)
	users    map[string]map[string]json.RawMessage // tag -> email -> client
}

// parse splits a configuration into the part that requires a restart when it
// changes (the skeleton) and the users of hot-capable inbounds.
func parse(cfg []byte) (*plan, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(cfg, &root); err != nil {
		return nil, fmt.Errorf("parse xray config: %w", err)
	}
	var inbounds []map[string]json.RawMessage
	if raw, ok := root["inbounds"]; ok {
		if err := json.Unmarshal(raw, &inbounds); err != nil {
			return nil, fmt.Errorf("parse inbounds: %w", err)
		}
	}
	p := &plan{inbounds: map[string]json.RawMessage{}, users: map[string]map[string]json.RawMessage{}}
	for i, ib := range inbounds {
		var proto, tag string
		json.Unmarshal(ib["protocol"], &proto)
		json.Unmarshal(ib["tag"], &tag)
		if !hotProtocols[proto] || tag == "" {
			continue
		}
		var settings map[string]json.RawMessage
		if err := json.Unmarshal(ib["settings"], &settings); err != nil || settings == nil {
			continue
		}
		var clients []json.RawMessage
		json.Unmarshal(settings["clients"], &clients)
		users := map[string]json.RawMessage{}
		hot := true
		for _, c := range clients {
			var who struct {
				Email string `json:"email"`
			}
			json.Unmarshal(c, &who)
			if who.Email == "" || users[who.Email] != nil {
				hot = false // users without (unique) emails cannot be addressed
				break
			}
			users[who.Email] = c
		}
		if !hot {
			continue
		}
		raw, _ := json.Marshal(ib)
		p.inbounds[tag] = raw
		p.users[tag] = users
		// An inbound with no users can build to a different handler type
		// (e.g. single-user Shadowsocks 2022), so emptiness is structural.
		settings["clients"] = json.RawMessage(fmt.Sprintf(`{"empty":%v}`, len(clients) == 0))
		sraw, _ := json.Marshal(settings)
		inbounds[i]["settings"] = sraw
	}
	if len(inbounds) > 0 {
		raw, _ := json.Marshal(inbounds)
		root["inbounds"] = raw
	}
	skel, _ := json.Marshal(root) // map keys are sorted: stable
	sum := sha256.Sum256(skel)
	p.skeleton = hex.EncodeToString(sum[:])
	return p, nil
}

// syncUsers applies the user difference between the running plan and p.
func (r *Runtime) syncUsers(p *plan) error {
	ctx := context.Background()
	im, ok := r.inst.GetFeature(inbound.ManagerType()).(inbound.Manager)
	if !ok {
		return errors.New("inbound manager unavailable")
	}
	tags := make([]string, 0, len(p.users))
	for tag := range p.users {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	for _, tag := range tags {
		want, have := p.users[tag], r.plan.users[tag]
		changed := false
		for email, c := range want {
			if old, ok := have[email]; !ok || !bytes.Equal(old, c) {
				changed = true
				break
			}
		}
		if !changed && len(want) == len(have) {
			continue
		}
		h, err := im.GetHandler(ctx, tag)
		if err != nil {
			return fmt.Errorf("inbound %s: %w", tag, err)
		}
		gi, ok := h.(proxy.GetInbound)
		if !ok {
			return fmt.Errorf("inbound %s: no proxy", tag)
		}
		um, ok := gi.GetInbound().(proxy.UserManager)
		if !ok {
			return fmt.Errorf("inbound %s does not support live user changes", tag)
		}
		for email, old := range have {
			if c, ok := want[email]; !ok || !bytes.Equal(old, c) {
				if err := um.RemoveUser(ctx, email); err != nil {
					return fmt.Errorf("remove %s from %s: %w", email, tag, err)
				}
			}
		}
		for email, c := range want {
			if old, ok := have[email]; ok && bytes.Equal(old, c) {
				continue
			}
			mu, err := memoryUser(p.inbounds[tag], c)
			if err != nil {
				return fmt.Errorf("user %s on %s: %w", email, tag, err)
			}
			if err := um.AddUser(ctx, mu); err != nil {
				return fmt.Errorf("add %s to %s: %w", email, tag, err)
			}
		}
	}
	return nil
}

// memoryUser builds the Xray user for one client entry of an inbound by
// building a one-user copy of the inbound with Xray's own config builder, so
// every protocol's account format is handled by Xray itself.
func memoryUser(inboundJSON, client json.RawMessage) (*protocol.MemoryUser, error) {
	var ib map[string]json.RawMessage
	if err := json.Unmarshal(inboundJSON, &ib); err != nil {
		return nil, err
	}
	var settings map[string]json.RawMessage
	if err := json.Unmarshal(ib["settings"], &settings); err != nil {
		return nil, err
	}
	settings["clients"] = json.RawMessage("[" + string(client) + "]")
	sraw, _ := json.Marshal(settings)
	one := map[string]json.RawMessage{
		"protocol": ib["protocol"], "settings": sraw,
		"port": json.RawMessage("1"), "listen": json.RawMessage(`"127.0.0.1"`), "tag": json.RawMessage(`"mahiru-user-probe"`),
	}
	raw, _ := json.Marshal(one)
	var d conf.InboundDetourConfig
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, err
	}
	hc, err := d.Build()
	if err != nil {
		return nil, err
	}
	msg, err := hc.ProxySettings.GetInstance()
	if err != nil {
		return nil, err
	}
	users := findUsers(msg.ProtoReflect())
	if len(users) != 1 {
		return nil, fmt.Errorf("expected one user, found %d", len(users))
	}
	return users[0].ToMemoryUser()
}

const userMessage protoreflect.FullName = "xray.common.protocol.User"

func findUsers(m protoreflect.Message) []*protocol.User {
	var out []*protocol.User
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.IsList() && fd.Message() != nil && fd.Message().FullName() == userMessage {
			l := v.List()
			for i := 0; i < l.Len(); i++ {
				if u, ok := l.Get(i).Message().Interface().(*protocol.User); ok {
					out = append(out, u)
				}
			}
		}
		return true
	})
	return out
}
