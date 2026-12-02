// Package agent is the Mahiru agent runtime running on every managed server.
package agent

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Config is persisted at /etc/mahiru/agent.json (0600).
type Config struct {
	PanelURL   string `json:"panel_url"`
	ServerID   string `json:"server_id"`
	Credential string `json:"credential"`
	WSURL      string `json:"ws_url"`
	PollURL    string `json:"poll_url"`
	// FallbackPanelURLs are earlier panel addresses (base URLs): when the
	// current one stays unreachable the agent tries these in turn.
	FallbackPanelURLs []string `json:"fallback_panel_urls,omitempty"`
	Mode              string   `json:"mode"` // ws | poll
	DataDir           string   `json:"data_dir"`
	// InsecureSkipVerify is never set by the installer; it exists for lab
	// setups with self-signed panels and must be enabled by hand.
	InsecureSkipVerify bool `json:"insecure_skip_verify,omitempty"`
	// PanelPin pins the panel's TLS public key ("sha256//<base64 SHA-256 of
	// the SubjectPublicKeyInfo>", as curl --pinnedpubkey): a panel with a
	// self-signed certificate is trusted by exactly that key, nothing else.
	PanelPin       string `json:"panel_pin,omitempty"`
	CACertFile     string `json:"ca_cert_file,omitempty"`
	ClientCertFile string `json:"client_cert_file,omitempty"` // optional mTLS
	ClientKeyFile  string `json:"client_key_file,omitempty"`
	LogLevel       string `json:"log_level,omitempty"`

	path string
}

// LoadConfig reads the config file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	c.path = path
	if c.ServerID == "" || c.Credential == "" || (c.WSURL == "" && c.PollURL == "") {
		return nil, errors.New("agent config incomplete; run `mahiru-agent register` first")
	}
	if c.DataDir == "" {
		c.DataDir = "/var/lib/mahiru-agent"
	}
	if c.Mode == "" {
		c.Mode = "ws"
	}
	return &c, nil
}

// Save writes the config atomically with 0600 permissions.
func (c *Config) Save(path string) error {
	if path == "" {
		path = c.path
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	c.path = path
	return os.Rename(tmp, path)
}

// panelEndpoints derives the WebSocket and polling URLs of a panel base URL.
func panelEndpoints(base string) (ws, poll string) {
	base = strings.TrimSuffix(base, "/")
	poll = base + "/api/agent/v1/poll"
	switch {
	case strings.HasPrefix(base, "https://"):
		ws = "wss://" + strings.TrimPrefix(base, "https://")
	default:
		ws = "ws://" + strings.TrimPrefix(base, "http://")
	}
	return ws + "/api/agent/v1/ws", poll
}

// ValidPanelURL accepts an http(s) base URL without path, query or user info.
func ValidPanelURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("panel address must look like https://agent.example.com or http://203.0.113.5:8080")
	}
	return nil
}
