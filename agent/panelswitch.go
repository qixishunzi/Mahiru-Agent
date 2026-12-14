package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Changing the panel address must never cut a server off: the agent checks
// the new address with its own credential before switching, keeps the old
// address as a fallback, and switches back by itself when it cannot connect
// through the new address within trialWindow.

const (
	trialWindow = 90 * time.Second
	// rotateAfter consecutive failed attempts move on to the next known address.
	rotateAfter = 4
	maxFallback = 3
)

var errKicked = errors.New("reconnecting to apply a new panel address")

// panelTrial is the configuration before a switch, restored when the new
// address does not work.
type panelTrial struct {
	panel, ws, poll, pin string
	fallbacks            []string
	until                time.Time
}

// baseOfLocked is the current configured panel base URL (cfgMu held).
func (c *Conn) baseOfLocked() string {
	if c.cfg.PanelURL != "" {
		return strings.TrimSuffix(c.cfg.PanelURL, "/")
	}
	if c.cfg.PollURL != "" {
		return strings.TrimSuffix(c.cfg.PollURL, "/api/agent/v1/poll")
	}
	u := strings.TrimSuffix(c.cfg.WSURL, "/api/agent/v1/ws")
	if strings.HasPrefix(u, "wss://") {
		return "https://" + strings.TrimPrefix(u, "wss://")
	}
	return "http://" + strings.TrimPrefix(u, "ws://")
}

// endpoints are the WebSocket and polling URLs in use: the configured ones,
// or those of a fallback address after repeated failures.
func (c *Conn) endpoints() (ws, poll string) {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	if c.active > 0 && c.active <= len(c.cfg.FallbackPanelURLs) {
		return panelEndpoints(c.cfg.FallbackPanelURLs[c.active-1])
	}
	return c.cfg.WSURL, c.cfg.PollURL
}

// Reconnect drops the current connection so the next one uses the current
// configuration.
func (c *Conn) Reconnect() {
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// markUp is called once a connection is established.
func (c *Conn) markUp() {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	c.fails = 0
	if c.trial != nil {
		c.trial = nil
		slog.Info("connected through the new panel address", "panel", c.baseOfLocked())
	}
	if c.active > 0 {
		slog.Warn("connected through a fallback panel address", "panel", c.cfg.FallbackPanelURLs[c.active-1])
	}
}

// afterFailure handles a failed connection attempt: undo a switch whose
// trial ran out, or move on to the next known address.
func (c *Conn) afterFailure() {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	if t := c.trial; t != nil {
		if time.Now().After(t.until) {
			slog.Warn("the new panel address did not work; switching back", "panel", t.panel)
			c.cfg.PanelURL, c.cfg.WSURL, c.cfg.PollURL, c.cfg.PanelPin, c.cfg.FallbackPanelURLs = t.panel, t.ws, t.poll, t.pin, t.fallbacks
			if hc, err := buildPanelClient(c.cfg); err == nil {
				c.setHTTPClientLocked(hc)
			}
			if err := c.cfg.Save(""); err != nil {
				slog.Error("restoring the panel address failed", "err", err)
			}
			c.trial, c.active, c.fails = nil, 0, 0
		}
		return
	}
	c.fails++
	if n := len(c.cfg.FallbackPanelURLs); n > 0 && c.fails >= rotateAfter {
		c.active = (c.active + 1) % (n + 1)
		c.fails = 0
		next := c.baseOfLocked()
		if c.active > 0 {
			next = c.cfg.FallbackPanelURLs[c.active-1]
		}
		slog.Warn("panel unreachable; trying another known address", "panel", next)
	}
}

// probePanel checks with this agent's credential that base reaches the
// panel and that the certificate satisfies candidatePin (system CA roots
// when candidatePin == "", or PinVerifier(candidatePin) when set).
func (c *Conn) probePanel(ctx context.Context, base string, pin ...string) error {
	var candidatePin string
	if len(pin) > 0 {
		candidatePin = strings.TrimSpace(pin[0])
	}
	c.cfgMu.Lock()
	probeCfg := *c.cfg
	c.cfgMu.Unlock()
	probeCfg.PanelPin = candidatePin
	hc, err := buildPanelClient(&probeCfg)
	if err != nil {
		return err
	}
	// the credential goes to this exact address only: a redirect (for
	// example from https to http on the same host) is not followed
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/agent/v1/ping", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.authHeader())
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// SwitchPanel moves the agent to another panel address (see TaskPanelSwitch).
// An optional candidate TLS public-key pin overrides the old pin ("" uses
// standard CA verification).
func (c *Conn) SwitchPanel(ctx context.Context, base string, pin ...string) (map[string]any, error) {
	base = strings.TrimSuffix(strings.TrimSpace(base), "/")
	if err := ValidPanelURL(base); err != nil {
		return nil, err
	}
	var candidatePin string
	if len(pin) > 0 {
		candidatePin = strings.TrimSpace(pin[0])
	}
	c.cfgMu.Lock()
	old := c.baseOfLocked()
	oldPin := strings.TrimSpace(c.cfg.PanelPin)
	c.cfgMu.Unlock()
	if old == base && oldPin == candidatePin {
		return map[string]any{"panel_url": base, "changed": false}, nil
	}
	if err := allowedDowngrade(old, base); err != nil {
		return nil, err
	}
	if err := c.probePanel(ctx, base, candidatePin); err != nil {
		return nil, fmt.Errorf("%s does not reach the panel from this server: %w", base, err)
	}
	c.cfgMu.Lock()
	t := &panelTrial{panel: c.cfg.PanelURL, ws: c.cfg.WSURL, poll: c.cfg.PollURL, pin: c.cfg.PanelPin,
		fallbacks: append([]string(nil), c.cfg.FallbackPanelURLs...), until: time.Now().Add(trialWindow)}
	fb := []string{old}
	for _, f := range c.cfg.FallbackPanelURLs {
		if f != base && f != old && len(fb) < maxFallback {
			fb = append(fb, f)
		}
	}
	c.cfg.PanelURL = base
	c.cfg.WSURL, c.cfg.PollURL = panelEndpoints(base)
	c.cfg.PanelPin = candidatePin
	c.cfg.FallbackPanelURLs = fb
	newClient, err := buildPanelClient(c.cfg)
	if err != nil {
		c.cfg.PanelURL, c.cfg.WSURL, c.cfg.PollURL, c.cfg.PanelPin, c.cfg.FallbackPanelURLs = t.panel, t.ws, t.poll, t.pin, t.fallbacks
		c.cfgMu.Unlock()
		return nil, err
	}
	if err := c.cfg.Save(""); err != nil {
		c.cfg.PanelURL, c.cfg.WSURL, c.cfg.PollURL, c.cfg.PanelPin, c.cfg.FallbackPanelURLs = t.panel, t.ws, t.poll, t.pin, t.fallbacks
		c.cfgMu.Unlock()
		return nil, err
	}
	c.setHTTPClientLocked(newClient)
	c.trial, c.active, c.fails = t, 0, 0
	c.cfgMu.Unlock()
	slog.Info("switching panel address", "from", old, "to", base)
	// let the task result go out on the current connection first
	time.AfterFunc(2*time.Second, c.Reconnect)
	return map[string]any{"panel_url": base, "changed": true, "fallback": old}, nil
}

// allowedDowngrade refuses moving from an https panel to a plain http one:
// the probe (and every later connection) would send the agent credential in
// clear. http stays possible when the agent already uses http, or for a
// loopback address (a panel on the same machine).
func allowedDowngrade(old, base string) error {
	if !strings.HasPrefix(strings.ToLower(base), "http://") || strings.HasPrefix(strings.ToLower(old), "http://") {
		return nil
	}
	u, err := url.Parse(base)
	if err != nil {
		return err
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to switch from %s to plain http (%s): the agent credential would be sent unencrypted; use https", old, base)
}
