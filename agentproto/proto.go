// Package agentproto is the only contract between the panel and agents:
// message envelopes, payloads, the desired-state bundle and its digest.
package agentproto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Proto is the protocol version.
const Proto = 1

// Message types.
const (
	// agent -> panel
	TypeHello       = "hello"
	TypeHeartbeat   = "heartbeat"
	TypeStateReport = "state_report"
	TypeTraffic     = "traffic_batch"
	TypeHealth      = "health_report"
	TypeTaskProg    = "task_progress"
	TypeTaskResult  = "task_result"
	TypeLogBatch    = "log_batch"
	TypeLiveConns   = "live_conns"
	TypeUsage       = "user_usage"
	// panel -> agent
	TypeDesired      = "desired_state"
	TypeAccess       = "access_update"
	TypeTask         = "task"
	TypeTaskCancel   = "task_cancel"
	TypeAck          = "ack"
	TypeCredRotate   = "credential_rotate"
	TypeResyncNeeded = "resync"
	TypeCluster      = "cluster_limits"
	TypeLiveWatch    = "live_watch"
)

// Envelope wraps every message.
type Envelope struct {
	Type    string          `json:"type"`
	ID      string          `json:"id"`
	TS      time.Time       `json:"ts"`
	ReplyTo string          `json:"reply_to,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// NewEnvelope marshals payload into an envelope.
func NewEnvelope(typ, id string, payload any) (Envelope, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return Envelope{}, err
		}
		raw = b
	}
	return Envelope{Type: typ, ID: id, TS: time.Now().UTC(), Payload: raw}, nil
}

// Decode unmarshals the payload.
func (e Envelope) Decode(dst any) error { return json.Unmarshal(e.Payload, dst) }

// RegisterRequest is POSTed to /api/agent/v1/register.
type RegisterRequest struct {
	Token        string   `json:"token"`
	AgentVersion string   `json:"agent_version"`
	Host         HostInfo `json:"host"`
}

// RegisterResponse is returned once.
type RegisterResponse struct {
	ServerID   string `json:"server_id"`
	Credential string `json:"credential"`
	WSURL      string `json:"ws_url"`
	PollURL    string `json:"poll_url"`
}

// HostInfo describes the machine.
type HostInfo struct {
	Hostname   string      `json:"hostname"`
	OS         string      `json:"os"`
	Kernel     string      `json:"kernel"`
	Arch       string      `json:"arch"`
	CPUModel   string      `json:"cpu_model"`
	CPUCores   int         `json:"cpu_cores"`
	MemTotal   int64       `json:"mem_total"`
	DiskTotal  int64       `json:"disk_total"`
	BootTime   time.Time   `json:"boot_time"`
	MachineID  string      `json:"machine_id"`
	Interfaces []Interface `json:"interfaces"`
}

// Interface is a network interface snapshot.
type Interface struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac"`
	MTU       int      `json:"mtu"`
	Up        bool     `json:"up"`
	Addresses []string `json:"addresses"`
	RxBytes   uint64   `json:"rx_bytes"`
	TxBytes   uint64   `json:"tx_bytes"`
	RxRate    int64    `json:"rx_rate"`
	TxRate    int64    `json:"tx_rate"`
}

// Hello is the first message after connecting.
type Hello struct {
	AgentVersion    string             `json:"agent_version"`
	Proto           int                `json:"proto"`
	BootID          string             `json:"boot_id"`
	AppliedRevision int64              `json:"applied_revision"`
	AppliedDigest   string             `json:"applied_digest"`
	Capabilities    ServerCapabilities `json:"capabilities"`
	Host            HostInfo           `json:"host"`
	PendingBatches  int                `json:"pending_batches"`
	// BinarySHA256 is the running agent binary's checksum: after an upgrade
	// the panel sees the new binary really runs before upgrading other servers
	BinarySHA256 string `json:"binary_sha256,omitempty"`
}

// Metrics is a resource sample.
type Metrics struct {
	CPU       float64 `json:"cpu"`
	Load1     float64 `json:"load1"`
	Load5     float64 `json:"load5"`
	Load15    float64 `json:"load15"`
	MemUsed   int64   `json:"mem_used"`
	MemTotal  int64   `json:"mem_total"`
	SwapUsed  int64   `json:"swap_used"`
	SwapTotal int64   `json:"swap_total"`
	DiskUsed  int64   `json:"disk_used"`
	DiskTotal int64   `json:"disk_total"`
	NetRxRate int64   `json:"net_rx_rate"`
	NetTxRate int64   `json:"net_tx_rate"`
	TCPConns  int     `json:"tcp_conns"`
	UDPConns  int     `json:"udp_conns"`
	Uptime    int64   `json:"uptime"`
}

// CoreStatus is the runtime state of one core instance.
type CoreStatus struct {
	InstanceID string    `json:"instance_id"`
	Kind       string    `json:"kind"`
	Version    string    `json:"version"`
	Running    bool      `json:"running"`
	PID        int       `json:"pid"`
	Since      time.Time `json:"since"`
	Error      string    `json:"error,omitempty"`
	Restarts   int       `json:"restarts"`
	// Stopped: stopped from the panel; it stays stopped (also across new
	// configurations and agent restarts) until started again
	Stopped bool `json:"stopped,omitempty"`
}

// DNS environments (DNSEnv.Status).
const (
	DNSNormal      = "normal"
	DNSFakeIP      = "fake_ip"     // the system resolver answers 198.18.0.0/15 (a Fake-IP proxy on the host)
	DNSUnreachable = "unreachable" // the system resolver answers nothing
)

// DNSEnv is what the server's own resolver does.
type DNSEnv struct {
	Status    string    `json:"status"`
	SampleIPs []string  `json:"sample_ips,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

// TargetHealth is the health of one forward target.
type TargetHealth struct {
	Addr      string `json:"addr"`
	Healthy   bool   `json:"healthy"`
	LatencyMs int    `json:"latency_ms"`
	Fails     int    `json:"fails"`
	Active    int    `json:"active"`
}

// ForwardRuleStatus is the runtime state of a forward rule.
type ForwardRuleStatus struct {
	ID        string         `json:"id"`
	Listening bool           `json:"listening"`
	Conns     int            `json:"conns"`
	Error     string         `json:"error,omitempty"`
	RxRate    int64          `json:"rx_rate"`
	TxRate    int64          `json:"tx_rate"`
	Targets   []TargetHealth `json:"targets"`
}

// Heartbeat carries periodic status.
type Heartbeat struct {
	Metrics    Metrics               `json:"metrics"`
	Cores      []CoreStatus          `json:"cores"`
	Forward    []ForwardRuleStatus   `json:"forward"`
	Interfaces []Interface           `json:"interfaces"`
	OnlineIPs  map[string]int        `json:"online_ips,omitempty"` // user id -> devices (distinct source IPs) online
	Online     map[string]OnlineUser `json:"online,omitempty"`     // user id -> live connections, IPs and speed
	Offline    bool                  `json:"offline_mode"`         // true if the agent entered conservative mode
	// Pending: while the panel watches live (LiveWatch), the bytes each user
	// identity used that are not in a traffic batch yet, so live totals need
	// not wait for the next batch (display only: billing uses the batches)
	Pending map[string]PendingTraffic `json:"pending,omitempty"`
	// DNS is the last check of the server's resolver
	DNS *DNSEnv `json:"dns,omitempty"`
}

// PendingTraffic is traffic counted but not yet sent in a traffic batch.
type PendingTraffic struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

// LiveWatch asks the agent to report every 3 seconds (heartbeats with online
// users, speeds and pending traffic) for the next Seconds (at most 60);
// the panel sends it again while someone watches.
type LiveWatch struct {
	Seconds int `json:"seconds"`
}

// OnlineUser is a user's live presence on a server.
type OnlineUser struct {
	IPs   []string `json:"ips,omitempty"` // source IPs with live connections
	Conns int      `json:"conns"`
	// node id -> live connections
	Nodes   map[string]int `json:"nodes,omitempty"`
	UpBps   int64          `json:"up_bps"` // bytes per second since the previous heartbeat
	DownBps int64          `json:"down_bps"`
	// unix time an automatic speed limit (自动限速) ends; 0 = none active
	AutoUntil int64 `json:"auto_until,omitempty"`
}

// Apply statuses.
const (
	StatusApplied    = "applied"
	StatusFailed     = "failed"
	StatusRolledBack = "rolled_back"
)

// StateReport reports the result of applying a bundle.
type StateReport struct {
	Revision int64  `json:"revision"`
	Digest   string `json:"digest"`
	Status   string `json:"status"`
	Stage    string `json:"stage,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Traffic item kinds.
const (
	ItemIdentity = "identity"
	ItemForward  = "forward_rule"
	ItemIface    = "iface"
	ItemLink     = "link"
	ItemInbound  = "inbound"
	ItemOutbound = "outbound"
)

// TrafficItem is one counter delta.
type TrafficItem struct {
	Kind  string `json:"kind"`
	ID    string `json:"id"`
	Up    int64  `json:"up"`
	Down  int64  `json:"down"`
	Conns int64  `json:"conns,omitempty"`
}

// MonitorItem is the traffic of one identity to one destination (traffic
// monitoring, switched on per server by an administrator). Only the
// destination host, port and byte counts are recorded, never content.
type MonitorItem struct {
	Identity string `json:"identity"`
	Host     string `json:"host"`               // requested or sniffed domain, else IP
	Port     int    `json:"port"`               //
	Network  string `json:"network"`            // tcp | udp
	Protocol string `json:"protocol,omitempty"` // sniffed: tls http quic bittorrent …
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
	Conns    int64  `json:"conns"`
}

// TrafficBatch is a persisted delta report.
type TrafficBatch struct {
	BatchID     string        `json:"batch_id"`
	Seq         int64         `json:"seq"`
	PeriodStart time.Time     `json:"period_start"`
	PeriodEnd   time.Time     `json:"period_end"`
	Items       []TrafficItem `json:"items"`
	Monitor     []MonitorItem `json:"monitor,omitempty"`
	IPs         []IPItem      `json:"ips,omitempty"`
}

// IPItem is the traffic of one identity from one client IP in a batch
// (the panel keeps it per day: who used how much from where).
type IPItem struct {
	Identity string `json:"identity"`
	IP       string `json:"ip"`
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
}

// HealthResult is a probe result.
type HealthResult struct {
	TargetKind string    `json:"target_kind"` // forward_target outbound node link
	TargetID   string    `json:"target_id"`
	OK         bool      `json:"ok"`
	LatencyMs  int       `json:"latency_ms"`
	LossPct    float64   `json:"loss_pct"`
	Error      string    `json:"error,omitempty"`
	At         time.Time `json:"at"`
}

// HealthReport batches probe results.
type HealthReport struct {
	Results []HealthResult `json:"results"`
}

// Task is a structured operation.
type Task struct {
	TaskID         string         `json:"task_id"`
	Kind           string         `json:"kind"`
	Params         map[string]any `json:"params"`
	TimeoutSec     int            `json:"timeout_sec"`
	IdempotencyKey string         `json:"idempotency_key,omitempty"`
}

// TaskProgress reports progress.
type TaskProgress struct {
	TaskID   string `json:"task_id"`
	Progress int    `json:"progress"`
	Message  string `json:"message"`
}

// Task result statuses.
const (
	TaskSucceeded = "succeeded"
	TaskFailed    = "failed"
	TaskCancelled = "cancelled"
)

// TaskResult reports completion.
type TaskResult struct {
	TaskID string         `json:"task_id"`
	Status string         `json:"status"`
	Result map[string]any `json:"result,omitempty"`
	Error  string         `json:"error,omitempty"`
}

// Ack acknowledges a message (traffic batches, credential rotation).
type Ack struct {
	Ref       string `json:"ref"`
	Duplicate bool   `json:"duplicate,omitempty"`
	Error     string `json:"error,omitempty"`
}

// LogBatch carries redacted log lines.
type LogBatch struct {
	Source string   `json:"source"`
	Lines  []string `json:"lines"`
}

// LiveConn is one open user connection (traffic monitoring, 实时): where it
// goes and how many bytes it moved so far.
type LiveConn struct {
	ID       uint64 `json:"id"` // unique while the agent runs
	Identity string `json:"identity"`
	Source   string `json:"source,omitempty"` // client IP
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Network  string `json:"network"`
	Protocol string `json:"protocol,omitempty"` // sniffed: tls, http, quic
	Inbound  string `json:"inbound,omitempty"`  // inbound tag
	Outbound string `json:"outbound,omitempty"` // outbound tag
	Start    int64  `json:"start"`              // unix seconds
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
}

// LiveConns is the agent's list of open user connections, sent every few
// seconds while traffic monitoring is on (largest first, capped; Total is
// the full count).
type LiveConns struct {
	At    int64      `json:"at"`
	Total int        `json:"total"`
	Conns []LiveConn `json:"conns"`
}

// CredentialRotate delivers a new agent credential.
type CredentialRotate struct {
	NewCredential string `json:"new_credential"`
}

// ---------------------------------------------------------------------------
// Desired state bundle
// ---------------------------------------------------------------------------

// Placeholders substituted by the agent when writing core configs.
const (
	PlaceholderCertDir = "{{MAHIRU_CERT_DIR}}"
	PlaceholderDataDir = "{{MAHIRU_DATA_DIR}}"
)

// CoreConfig is a compiled core configuration.
type CoreConfig struct {
	InstanceID string          `json:"instance_id"`
	Kind       string          `json:"kind"`
	Version    string          `json:"version,omitempty"`
	APIPort    int             `json:"api_port,omitempty"`
	Config     json.RawMessage `json:"config"`
	Listen     []PortSpec      `json:"listen"` // ports the instance must listen on (for verification)
	Identities []string        `json:"identities,omitempty"`
	// DNSAuto: the configuration has no dns section and the agent fills one
	// in when the server's own resolver is unusable (DNSEnv): Fake-IP
	// answers or no answers at all
	DNSAuto bool `json:"dns_auto,omitempty"`
}

// PortSpec is a listening socket.
type PortSpec struct {
	Network string `json:"network"` // tcp udp
	Port    int    `json:"port"`
}

// ForwardTarget is an upstream address.
type ForwardTarget struct {
	Address string `json:"address"` // host:port
	Weight  int    `json:"weight,omitempty"`
	Backup  bool   `json:"backup,omitempty"`
}

// ForwardRule is a compiled forward rule.
type ForwardRule struct {
	ID               string          `json:"id"`
	Protocol         string          `json:"protocol"` // tcp udp both
	Listen           string          `json:"listen"`   // host:port
	PortCount        int             `json:"port_count,omitempty"`
	Targets          []ForwardTarget `json:"targets"`
	Strategy         string          `json:"strategy"`
	LB               LBParams        `json:"lb"`
	Engine           string          `json:"engine"`
	SpeedLimitBps    int64           `json:"speed_limit_bps,omitempty"`
	ConnLimit        int             `json:"conn_limit,omitempty"`
	IdleTimeoutSec   int             `json:"idle_timeout_sec,omitempty"`
	ConnectTimeoutMs int             `json:"connect_timeout_ms,omitempty"`
	ACL              ForwardACL      `json:"acl"`
	ProxyProtocol    int             `json:"proxy_protocol,omitempty"`
	HealthCheck      HealthCheckSpec `json:"health_check"`
	QuotaBytes       int64           `json:"quota_bytes,omitempty"` // remaining; 0 = unlimited
}

// Identity is an authorised user credential on this server.
type Identity struct {
	Identity    string     `json:"identity"`
	UserID      string     `json:"user_id"`
	NodeID      string     `json:"node_id"`
	ExpireAt    *time.Time `json:"expire_at,omitempty"`
	BudgetBytes int64      `json:"budget_bytes"` // -1 unlimited; remaining raw bytes the identity may use
}

// AccessPolicy is the offline authorisation policy.
type AccessPolicy struct {
	OfflineGraceSec    int   `json:"offline_grace_sec"`
	OfflineBudgetBytes int64 `json:"offline_budget_bytes,omitempty"` // max unacknowledged bytes per limited identity while offline (0 = no extra cap)
	Enforce            bool  `json:"enforce"`
}

// Access is the access-control state (budgets change without revisions).
type Access struct {
	Version    int64        `json:"version"`
	Policy     AccessPolicy `json:"policy"`
	Identities []Identity   `json:"identities"`
	// Limits are enforced by the agent on the embedded core and change live
	// (they are not part of the bundle digest).
	Limits AccessLimits `json:"limits"`
}

// AccessLimits are the effective limits for this server.
type AccessLimits struct {
	// user id -> limit; "<user id>/<node id>" overrides it on one node (with
	// a quota of its own there)
	Users map[string]UserLimit `json:"users,omitempty"`
	Nodes map[string]NodeLimit `json:"nodes,omitempty"` // node id -> aggregate limit
	// user id -> automatic speed-limit rules (自动限速), judged on this server
	Auto map[string][]AutoLimit `json:"auto,omitempty"`
}

// AutoLimit slows a user down for a while once they run too fast: trigger
// "sustained" fires after their speed stayed at or above ThresholdBps for
// DurationSec, "burst" after Count separate bursts above it within
// WindowSec. They are then capped at LimitBps (never above their own limit)
// for LimitSec, after which their own limit applies again. Speed is the
// faster of upload and download, in bits per second.
type AutoLimit struct {
	Trigger      string `json:"trigger"` // sustained | burst
	ThresholdBps int64  `json:"threshold_bps"`
	LimitBps     int64  `json:"limit_bps"`
	DurationSec  int    `json:"duration_sec,omitempty"`
	WindowSec    int    `json:"window_sec,omitempty"`
	Count        int    `json:"count,omitempty"`
	LimitSec     int    `json:"limit_sec"`
}

// UserLimit limits one user on this server (all of the user's nodes and
// connections together). Speeds are bits per second; zero means unlimited.
type UserLimit struct {
	UpBps    int64 `json:"up_bps,omitempty"`
	DownBps  int64 `json:"down_bps,omitempty"`
	MaxConns int   `json:"max_conns,omitempty"`
	MaxIPs   int   `json:"max_ips,omitempty"` // devices: distinct source IPs
}

// UserUsage (agent -> panel, every few seconds while users with limits are
// online) lets the panel enforce a user's limits across all servers: speed
// and devices are totals, not per server.
type UserUsage struct {
	IntervalMs int64              `json:"interval_ms"` // since the previous report
	Users      map[string]UserUse `json:"users"`
}

// UserUse is one user on this server.
type UserUse struct {
	Limit UserLimit `json:"limit"`         // the user's limit (the total across servers)
	IPs   []string  `json:"ips,omitempty"` // devices holding a slot here
	Conns int       `json:"conns"`
	Up    int64     `json:"up"`   // bytes in the interval
	Down  int64     `json:"down"` // bytes in the interval
}

// ClusterLimits (panel -> agent) is what the other servers use: the agent
// counts those devices and connections against the user's limits, and its
// speed buckets get this server's share of the user's total. An entry not
// refreshed within TTLSec falls back to the plain per-server limits.
type ClusterLimits struct {
	TTLSec int                    `json:"ttl_sec"`
	Users  map[string]ClusterUser `json:"users"`
}

// ClusterUser is one user's state on the other servers.
type ClusterUser struct {
	RemoteIPs   []string `json:"remote_ips,omitempty"`
	RemoteConns int      `json:"remote_conns,omitempty"`
	UpBps       int64    `json:"up_bps,omitempty"`   // this server's share; 0 = the full limit
	DownBps     int64    `json:"down_bps,omitempty"` // this server's share; 0 = the full limit
}

// NodeLimit is the aggregate speed limit of one node (all users together).
type NodeLimit struct {
	UpBps   int64 `json:"up_bps,omitempty"`
	DownBps int64 `json:"down_bps,omitempty"`
}

// Certificate is a deployed TLS certificate.
type Certificate struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

// WGPeer is a WireGuard peer.
type WGPeer struct {
	PublicKey    string   `json:"public_key"`
	PresharedKey string   `json:"preshared_key,omitempty"`
	AllowedIPs   []string `json:"allowed_ips"`
	Endpoint     string   `json:"endpoint,omitempty"`
	KeepaliveSec int      `json:"keepalive_sec,omitempty"`
}

// WGInterface is a managed WireGuard interface.
type WGInterface struct {
	Name       string   `json:"name"`
	PrivateKey string   `json:"private_key"`
	Addresses  []string `json:"addresses"`
	ListenPort int      `json:"listen_port,omitempty"`
	MTU        int      `json:"mtu,omitempty"`
	Table      string   `json:"table,omitempty"`
	Peers      []WGPeer `json:"peers"`
}

// ManagedFile is a file owned by Mahiru (nginx configs).
type ManagedFile struct {
	Name    string `json:"name"` // file name only; directory decided by agent
	Kind    string `json:"kind"` // http stream
	Content string `json:"content"`
}

// NginxConfig is the set of managed nginx files.
type NginxConfig struct {
	Files []ManagedFile `json:"files"`
}

// PortHop redirects a UDP port range to a single port (Hysteria2 hopping).
type PortHop struct {
	ID       string `json:"id"`
	Network  string `json:"network"`
	FromPort int    `json:"from_port"`
	ToPort   int    `json:"to_port"`
	Target   int    `json:"target"`
}

// AgentSettings tunes agent loops.
type AgentSettings struct {
	HeartbeatSec int `json:"heartbeat_sec"`
	CollectSec   int `json:"collect_sec"`
	ReportSec    int `json:"report_sec"`
	// TrafficMonitor records the destinations (host, port, bytes) of user
	// connections; it turns off kernel splice on this server.
	TrafficMonitor bool `json:"traffic_monitor,omitempty"`
}

// Bundle is the full desired state of one server.
type Bundle struct {
	ServerID     string        `json:"server_id"`
	Revision     int64         `json:"revision"`
	Digest       string        `json:"digest"`
	GeneratedAt  time.Time     `json:"generated_at"`
	Cores        []CoreConfig  `json:"cores"`
	Forward      []ForwardRule `json:"forward"`
	Access       Access        `json:"access"`
	Certificates []Certificate `json:"certificates"`
	WireGuard    []WGInterface `json:"wireguard"`
	Nginx        *NginxConfig  `json:"nginx,omitempty"`
	PortHops     []PortHop     `json:"port_hops"`
	Settings     AgentSettings `json:"settings"`
}

// ComputeDigest returns the configuration digest. Volatile fields (revision,
// timestamps, access version and budgets) are excluded so that budget refreshes
// do not create new revisions or restart anything.
func (b *Bundle) ComputeDigest() string {
	c := *b
	c.Revision, c.Digest, c.GeneratedAt = 0, "", time.Time{}
	c.Access.Version = 0
	c.Access.Policy.OfflineBudgetBytes = 0
	c.Access.Limits = AccessLimits{}
	ids := make([]Identity, len(b.Access.Identities))
	for i, id := range b.Access.Identities {
		id.BudgetBytes = 0
		ids[i] = id
	}
	c.Access.Identities = ids
	for i := range c.Cores {
		c.Cores[i].Config = compact(c.Cores[i].Config)
	}
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func compact(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return raw
	}
	b, _ := json.Marshal(v) // maps are marshalled with sorted keys
	return b
}

// ProxyTestResultPrefix starts the result line of `mahiru-agent proxy-test`
// (the outbound.test parameters on stdin; the panel runs it to test nodes
// from its own network).
const ProxyTestResultPrefix = "MAHIRU-PROXY-TEST "

// Task kinds (whitelist).
const (
	TaskCoreInstall   = "core.install"
	TaskCoreUninstall = "core.uninstall"
	TaskCoreRestart   = "core.restart"
	TaskCoreStop      = "core.stop"
	TaskCoreStart     = "core.start"
	TaskServiceReload = "service.reload"
	TaskNginxInstall  = "nginx.install"
	TaskSpeedtest     = "speedtest.run"
	TaskProbeEgress   = "probe.egress"
	TaskTraceroute    = "diag.traceroute"
	TaskMTR           = "diag.mtr"
	TaskAgentUpgrade  = "agent.upgrade"
	TaskLogsTail      = "logs.tail"
	TaskOutboundTest  = "outbound.test"
	// TaskRealityProbe checks candidate REALITY target sites from the server
	// (TLS 1.3 + X25519, HTTP/2, certificate, latency). Params: targets []string
	// ("domain" or "domain:port", at most 20).
	TaskRealityProbe = "reality.probe"
	// TaskPanelSwitch moves the agent to another panel address (the panel's
	// "Agent 通信地址"). Params: panel_url ("https://agent.example.com").
	// The agent first checks the address with its credential, then switches
	// and keeps the old one as a fallback; if it cannot connect through the
	// new address within 90 s it switches back by itself.
	TaskPanelSwitch = "agent.panel_switch"
	// TaskAgentUninstall removes the agent from the server once the panel
	// has deleted it: what `mahiru-node uninstall --purge` does (service,
	// binary, configuration, data, Mahiru's nftables tables, mh* links and
	// nginx files), run detached so it outlives the agent it stops.
	TaskAgentUninstall = "agent.uninstall"
	// TaskDNSDetect checks the server's resolver again (DNSEnv) and, when
	// the result changed, re-renders a configuration in DNS auto mode.
	TaskDNSDetect = "dns.detect"
)

// TaskKinds is the whitelist of task kinds.
var TaskKinds = []string{TaskCoreInstall, TaskCoreUninstall, TaskCoreRestart, TaskCoreStop, TaskCoreStart,
	TaskServiceReload, TaskNginxInstall, TaskSpeedtest, TaskProbeEgress, TaskTraceroute, TaskMTR,
	TaskAgentUpgrade, TaskLogsTail, TaskOutboundTest, TaskRealityProbe, TaskPanelSwitch, TaskAgentUninstall, TaskDNSDetect}

// ValidTaskKind reports whether k is whitelisted.
func ValidTaskKind(k string) bool {
	for _, v := range TaskKinds {
		if v == k {
			return true
		}
	}
	return false
}
