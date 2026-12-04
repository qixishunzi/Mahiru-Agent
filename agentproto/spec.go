package agentproto

// Spec types shared by the panel (which stores them) and the agent (which
// applies them). The panel's model package aliases them.

// ForwardACL restricts source addresses.
type ForwardACL struct {
	Allow []string `json:"allow,omitempty"`
	Deny  []string `json:"deny,omitempty"`
}

// HealthCheckSpec configures target health checks.
type HealthCheckSpec struct {
	Enabled      bool   `json:"enabled"`
	Kind         string `json:"kind,omitempty"` // tcp udp http https proxy
	IntervalSec  int    `json:"interval_sec,omitempty"`
	TimeoutMs    int    `json:"timeout_ms,omitempty"`
	Rise         int    `json:"rise,omitempty"`
	Fall         int    `json:"fall,omitempty"`
	URL          string `json:"url,omitempty"`
	ExpectStatus int    `json:"expect_status,omitempty"`
	CooldownSec  int    `json:"cooldown_sec,omitempty"`
	UDPPayload   string `json:"udp_payload_hex,omitempty"`
}

// LBParams tunes load balancing.
type LBParams struct {
	HysteresisPct  int            `json:"hysteresis_pct,omitempty"`
	CooldownSec    int            `json:"cooldown_sec,omitempty"`
	ScoreWeights   map[string]int `json:"score_weights,omitempty"` // latency loss load traffic bandwidth uptime weight
	HashKey        string         `json:"hash_key,omitempty"`      // source_ip | source_ip_port
	DrainSec       int            `json:"drain_sec,omitempty"`
	MaxFailoverPer int            `json:"max_failover_per_min,omitempty"`
}

// ServerCapabilities is what an agent reports its host can do.
type ServerCapabilities struct {
	Cores          map[string]CoreCapability `json:"cores,omitempty"` // kind -> capability
	Nftables       bool                      `json:"nftables"`
	TC             bool                      `json:"tc"`
	WireGuard      bool                      `json:"wireguard"`
	Nginx          string                    `json:"nginx,omitempty"` // version or ""
	Systemd        bool                      `json:"systemd"`
	Init           string                    `json:"init,omitempty"`      // systemd | openrc
	Container      string                    `json:"container,omitempty"` // lxc, openvz, docker… ("" on a VM)
	Traceroute     bool                      `json:"traceroute"`
	MTR            bool                      `json:"mtr"`
	IPv6           bool                      `json:"ipv6"`
	PackageMgr     string                    `json:"package_manager,omitempty"`
	Root           bool                      `json:"root"`
	ForwardEngines []string                  `json:"forward_engines,omitempty"`
	// XrayManage: the agent keeps a stopped Xray stopped across bundles,
	// has Xray's metrics and gRPC API services, and understands
	// CoreConfig.DNSAuto (agent 0.1.1+)
	XrayManage bool `json:"xray_manage,omitempty"`
}

// CoreCapability is one proxy core on a server.
type CoreCapability struct {
	Installed bool   `json:"installed"`
	Version   string `json:"version,omitempty"`
	Embedded  bool   `json:"embedded,omitempty"` // built into the agent (Mahiru Xray fork)
}
