// Package scripts holds the agent management script (mahiru-node.sh). The
// Mahiru panel serves it at /install-agent.sh with its own address filled in
// (the __MAHIRU_PANEL_URL__ placeholder).
package scripts

import _ "embed"

// Node is scripts/mahiru-node.sh.
//
//go:embed mahiru-node.sh
var Node string
