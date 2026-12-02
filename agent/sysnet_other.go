//go:build !linux

package agent

import (
	"errors"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

// otherSystem refuses OS level networking off Linux.
type otherSystem struct{}

// NewSystem returns the non-Linux system applier.
func NewSystem() System { return otherSystem{} }

var errUnsupported = errors.New("only supported on Linux agents")

func (otherSystem) ApplyPortHops(h []agentproto.PortHop) error {
	if len(h) > 0 {
		return errUnsupported
	}
	return nil
}
func (otherSystem) ApplyNftForward(r []agentproto.ForwardRule) error {
	if len(r) > 0 {
		return errUnsupported
	}
	return nil
}
func (otherSystem) ApplyWireGuard(i []agentproto.WGInterface) error {
	if len(i) > 0 {
		return errUnsupported
	}
	return nil
}
func (otherSystem) ApplyNginx(c *agentproto.NginxConfig, _ string) error {
	if c != nil && len(c.Files) > 0 {
		return errUnsupported
	}
	return nil
}
