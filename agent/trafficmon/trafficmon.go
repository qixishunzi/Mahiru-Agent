// Package trafficmon aggregates the destinations of finished user connections
// for traffic monitoring: per identity, destination host, port and network it
// keeps byte and connection counts until the next collection. Content is never
// looked at; the destination is what Xray resolved for routing (the requested
// or sniffed domain, else the IP).
package trafficmon

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/common/session"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

// Other is the host of destinations beyond the per-collection cap.
const Other = "(other)"

type key struct {
	identity, host, network string
	port                    int
}

// Recorder collects monitor items between two Take calls. It is safe for
// concurrent use.
type Recorder struct {
	mu  sync.Mutex
	max int
	m   map[key]*agentproto.MonitorItem
}

// New returns a recorder holding at most max distinct destinations per
// collection; further ones are folded into Other per identity.
func New(max int) *Recorder {
	if max <= 0 {
		max = 20000
	}
	return &Recorder{max: max, m: map[key]*agentproto.MonitorItem{}}
}

// RecordRoute books one finished connection from a race-free route snapshot.
func (r *Recorder) RecordRoute(identity, host string, port int, network, proto string, up, down int64) {
	if host == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	k := key{identity, host, network, port}
	it := r.m[k]
	if it == nil {
		if len(r.m) >= r.max {
			k = key{identity: identity, host: Other}
			it = r.m[k]
			proto = ""
		}
		if it == nil {
			it = &agentproto.MonitorItem{Identity: identity, Host: k.host, Port: k.port, Network: k.network, Protocol: proto}
			r.m[k] = it
		}
	}
	it.Up += up
	it.Down += down
	it.Conns++
	if it.Protocol == "" {
		it.Protocol = proto
	}
}

// Record books one finished connection from a static context.
func (r *Recorder) Record(ctx context.Context, identity string, up, down int64) {
	host, port, network := Target(ctx)
	r.RecordRoute(identity, host, port, network, Protocol(ctx), up, down)
}

// Take returns the items since the last call and starts over.
func (r *Recorder) Take() []agentproto.MonitorItem {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.m) == 0 {
		return nil
	}
	out := make([]agentproto.MonitorItem, 0, len(r.m))
	for _, it := range r.m {
		out = append(out, *it)
	}
	r.m = map[key]*agentproto.MonitorItem{}
	return out
}

// Route is the inbound and outbound tag of a connection.
func Route(ctx context.Context) (inbound, outbound string) {
	if in := session.InboundFromContext(ctx); in != nil {
		inbound = in.Tag
	}
	if obs := session.OutboundsFromContext(ctx); len(obs) > 0 {
		outbound = obs[len(obs)-1].Tag
	}
	return inbound, outbound
}

// Protocol is the sniffed protocol of a connection ("" when unknown).
func Protocol(ctx context.Context) string {
	if c := session.ContentFromContext(ctx); c != nil {
		return c.Protocol
	}
	return ""
}

// Target is the destination Xray dispatched the connection to: the routing
// target when sniffing found a domain, otherwise the (possibly sniffed)
// target, otherwise the original request.
func Target(ctx context.Context) (host string, port int, network string) {
	obs := session.OutboundsFromContext(ctx)
	if len(obs) == 0 {
		return "", 0, ""
	}
	ob := obs[len(obs)-1]
	d := ob.Target
	if ob.RouteTarget.IsValid() && ob.RouteTarget.Address.Family().IsDomain() {
		d = ob.RouteTarget
	} else if !d.IsValid() {
		d = ob.OriginalTarget
	}
	if !d.IsValid() {
		return "", 0, ""
	}
	return d.Address.String(), int(d.Port), d.Network.SystemString()
}
