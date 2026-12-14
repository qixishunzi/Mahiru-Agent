package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
	"github.com/qixishunzi/Mahiru-Agent/internal/id"
)

// Conn maintains the panel connection (WebSocket with HTTP polling fallback).
type Conn struct {
	cfg      *Config
	cfgMu    sync.Mutex
	httpc    *http.Client
	httpcPtr atomic.Pointer[http.Client]
	out      chan agentproto.Envelope
	retryMu  sync.Mutex
	retryOut []agentproto.Envelope
	Handler  func(env agentproto.Envelope)
	Hello    func() agentproto.Envelope

	connected   atomic.Bool
	lastContact atomic.Pointer[time.Time]
	via         atomic.Value // string

	// tunable intervals (0 uses defaults; overridden in unit tests)
	wsConfirmWait   time.Duration
	wsPingInterval  time.Duration
	pollMinInterval time.Duration

	// panel address switching and fallback (panelswitch.go), under cfgMu
	kick   chan struct{}
	active int // 0: the configured address; n: FallbackPanelURLs[n-1]
	fails  int
	trial  *panelTrial
}

// PinVerifier checks that the server's leaf certificate has the pinned public
// key ("sha256//<base64>" or the bare base64 of the SPKI SHA-256).
func PinVerifier(pin string) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	want := strings.TrimPrefix(strings.TrimSpace(pin), "sha256//")
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("panel sent no certificate")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return err
		}
		sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if base64.StdEncoding.EncodeToString(sum[:]) != want {
			return errors.New("panel certificate does not match the pinned key")
		}
		return nil
	}
}

// TLSConfig is the client TLS configuration for talking to the panel.
func TLSConfig(cfg *Config) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.InsecureSkipVerify} //nolint:gosec // opt-in lab setting
	if cfg.PanelPin != "" {
		// the pin replaces CA verification: only this exact key is accepted
		tc.InsecureSkipVerify = true //nolint:gosec // verified by VerifyPeerCertificate
		tc.VerifyPeerCertificate = PinVerifier(cfg.PanelPin)
	}
	if cfg.CACertFile != "" {
		pem, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid CA certificate file")
		}
		tc.RootCAs = pool
	}
	if cfg.ClientCertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("client certificate: %w", err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	return tc, nil
}

func buildPanelClient(cfg *Config) (*http.Client, error) {
	tc, err := TLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{TLSClientConfig: tc, Proxy: nil, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 40 * time.Second}
	return &http.Client{Transport: tr}, nil
}

// NewConn builds the connection with the configured TLS settings.
func NewConn(cfg *Config) (*Conn, error) {
	hc, err := buildPanelClient(cfg)
	if err != nil {
		return nil, err
	}
	c := &Conn{cfg: cfg, httpc: hc, out: make(chan agentproto.Envelope, 1024), kick: make(chan struct{}, 1)}
	c.httpcPtr.Store(hc)
	c.via.Store("")
	return c, nil
}

func (c *Conn) httpClient() *http.Client {
	if hc := c.httpcPtr.Load(); hc != nil {
		return hc
	}
	return c.httpc
}

func (c *Conn) setHTTPClientLocked(hc *http.Client) {
	c.httpc = hc
	c.httpcPtr.Store(hc)
}

func (c *Conn) wsConfirmDelay() time.Duration {
	if c.wsConfirmWait > 0 {
		return c.wsConfirmWait
	}
	return 2 * time.Second
}

func (c *Conn) wsPingEvery() time.Duration {
	if c.wsPingInterval > 0 {
		return c.wsPingInterval
	}
	return 20 * time.Second
}

func (c *Conn) pollMinWait() time.Duration {
	if c.pollMinInterval > 0 {
		return c.pollMinInterval
	}
	return time.Second
}

func (c *Conn) prependRetry(msgs []agentproto.Envelope) {
	if len(msgs) == 0 {
		return
	}
	c.retryMu.Lock()
	cp := make([]agentproto.Envelope, 0, len(msgs)+len(c.retryOut))
	cp = append(cp, msgs...)
	cp = append(cp, c.retryOut...)
	if len(cp) > 2048 {
		cp = cp[:2048]
	}
	c.retryOut = cp
	c.retryMu.Unlock()
}

func (c *Conn) popRetry() (agentproto.Envelope, bool) {
	c.retryMu.Lock()
	defer c.retryMu.Unlock()
	if len(c.retryOut) == 0 {
		return agentproto.Envelope{}, false
	}
	env := c.retryOut[0]
	c.retryOut = c.retryOut[1:]
	return env, true
}

// Connected reports whether a session is up.
func (c *Conn) Connected() bool { return c.connected.Load() }

// Via returns the transport in use.
func (c *Conn) Via() string { return c.via.Load().(string) }

// LastContact returns the time of the last successful exchange (monotonic reading preserved).
func (c *Conn) LastContact() time.Time {
	if p := c.lastContact.Load(); p != nil {
		return *p
	}
	return time.Time{}
}

func (c *Conn) touch() {
	now := time.Now()
	c.lastContact.Store(&now)
}

// Send enqueues a message. Non-critical messages are dropped when the queue
// is full; traffic batches are safe because they live in the spool.
func (c *Conn) Send(typ string, payload any) {
	env, err := agentproto.NewEnvelope(typ, id.New("msg"), payload)
	if err != nil {
		return
	}
	select {
	case c.out <- env:
	default:
		slog.Warn("panel send queue full; message dropped", "type", typ)
	}
}

func (c *Conn) authHeader() string {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	return "Mahiru-Agent " + c.cfg.ServerID + ":" + c.cfg.Credential
}

// UpdateCredential replaces the credential (after rotation) and persists it.
func (c *Conn) UpdateCredential(cred string) error {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	old := c.cfg.Credential
	c.cfg.Credential = cred
	if err := c.cfg.Save(""); err != nil {
		c.cfg.Credential = old
		return err
	}
	return nil
}

// Run maintains the connection until ctx is done.
func (c *Conn) Run(ctx context.Context) {
	backoff := time.Second
	wsFailures := 0
	var pollUntil time.Time
	for ctx.Err() == nil {
		usePoll := c.cfg.Mode == "poll" || time.Now().Before(pollUntil) || c.cfg.WSURL == ""
		var err error
		start := time.Now()
		if usePoll {
			c.via.Store("poll")
			err = c.runPoll(ctx, pollUntil)
		} else {
			c.via.Store("ws")
			err = c.runWS(ctx)
			// a reconnect asked for (new panel address) is not a failure
			if err != nil && !errors.Is(err, errKicked) && time.Since(start) < 30*time.Second {
				wsFailures++
				if wsFailures >= 3 && c.cfg.PollURL != "" {
					slog.Warn("websocket unavailable, falling back to HTTP polling for 5 minutes")
					pollUntil = time.Now().Add(5 * time.Minute)
					wsFailures = 0
				}
			} else {
				wsFailures = 0
			}
		}
		up := c.connected.Load()
		c.connected.Store(false)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errKicked) {
			backoff = time.Second
			continue
		}
		if !up {
			c.afterFailure()
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		if err != nil {
			slog.Warn("panel connection lost", "err", err, "retry_in", backoff)
		}
		jitter := time.Duration(rand.Int64N(int64(backoff/2) + 1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff + jitter):
		}
		backoff *= 2
		if backoff > 60*time.Second {
			backoff = 60 * time.Second
		}
	}
}

func (c *Conn) runWS(ctx context.Context) error {
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	hdr := http.Header{}
	hdr.Set("Authorization", c.authHeader())
	hdr.Set("User-Agent", "mahiru-agent")
	wsURL, _ := c.endpoints()
	conn, resp, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{HTTPClient: c.httpClient(), HTTPHeader: hdr,
		CompressionMode: websocket.CompressionContextTakeover})
	cancel()
	if err != nil {
		if resp != nil && resp.StatusCode == 401 {
			return fmt.Errorf("panel rejected credentials (revoked or server deleted): %w", err)
		}
		return err
	}
	conn.SetReadLimit(64 << 20)
	defer conn.Close(websocket.StatusNormalClosure, "")
	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	write := func(env agentproto.Envelope) error {
		b, _ := json.Marshal(env)
		wctx, wc := context.WithTimeout(sctx, 30*time.Second)
		defer wc()
		return conn.Write(wctx, websocket.MessageText, b)
	}
	if c.Hello != nil {
		if err := write(c.Hello()); err != nil {
			return err
		}
	}
	var confirmed sync.Once
	confirmUp := func() {
		confirmed.Do(func() {
			c.connected.Store(true)
			c.touch()
			slog.Info("connected to panel", "via", "ws")
			c.markUp()
		})
	}
	errc := make(chan error, 4)
	go func() {
		select {
		case <-sctx.Done():
		case <-c.kick:
			errc <- errKicked
		}
	}()
	go func() {
		for {
			if env, ok := c.popRetry(); ok {
				if err := write(env); err != nil {
					c.prependRetry([]agentproto.Envelope{env})
					errc <- err
					return
				}
				continue
			}
			select {
			case <-sctx.Done():
				errc <- sctx.Err()
				return
			case env := <-c.out:
				if err := write(env); err != nil {
					c.prependRetry([]agentproto.Envelope{env})
					errc <- err
					return
				}
			}
		}
	}()
	go func() {
		for {
			_, data, err := conn.Read(sctx)
			if err != nil {
				errc <- err
				return
			}
			var env agentproto.Envelope
			if json.Unmarshal(data, &env) == nil && env.Type != "" {
				c.touch()
				confirmUp()
				if c.Handler != nil {
					c.Handler(env)
				}
			}
		}
	}()
	go func() {
		t := time.NewTimer(c.wsConfirmDelay())
		select {
		case <-sctx.Done():
			t.Stop()
			return
		case <-t.C:
			pctx, pc := context.WithTimeout(sctx, 10*time.Second)
			perr := conn.Ping(pctx)
			pc()
			if perr != nil {
				errc <- perr
				return
			}
			c.touch()
			confirmUp()
		}
		ticker := time.NewTicker(c.wsPingEvery())
		defer ticker.Stop()
		for {
			select {
			case <-sctx.Done():
				return
			case <-ticker.C:
				pctx, pc := context.WithTimeout(sctx, 10*time.Second)
				perr := conn.Ping(pctx)
				pc()
				if perr != nil {
					errc <- perr
					return
				}
				c.touch()
			}
		}
	}()
	err = <-errc
	return err
}

func (c *Conn) runPoll(ctx context.Context, until time.Time) error {
	first := true
	for ctx.Err() == nil {
		if !until.IsZero() && time.Now().After(until) && c.cfg.Mode != "poll" {
			return nil // try websocket again
		}
		select {
		case <-c.kick:
			return errKicked
		default:
		}
		iterStart := time.Now()
		_, pollURL := c.endpoints()
		var batch []agentproto.Envelope
		var drained []agentproto.Envelope
		if first && c.Hello != nil {
			batch = append(batch, c.Hello())
		}
		for len(batch) < 100 {
			if env, ok := c.popRetry(); ok {
				batch = append(batch, env)
				drained = append(drained, env)
				continue
			}
			break
		}
	drain:
		for len(batch) < 100 {
			select {
			case env := <-c.out:
				batch = append(batch, env)
				drained = append(drained, env)
			default:
				break drain
			}
		}
		body, _ := json.Marshal(batch)
		if batch == nil {
			body = []byte("[]")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, pollURL, bytes.NewReader(body))
		if err != nil {
			c.prependRetry(drained)
			return err
		}
		req.Header.Set("Authorization", c.authHeader())
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.httpClient().Do(req)
		if err != nil {
			c.prependRetry(drained)
			return err
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			c.prependRetry(drained)
			return fmt.Errorf("poll: HTTP %d", resp.StatusCode)
		}
		if rerr != nil {
			c.prependRetry(drained)
			return rerr
		}
		if first {
			c.connected.Store(true)
			slog.Info("connected to panel", "via", "poll")
			c.markUp()
			first = false
		}
		c.touch()
		var in []agentproto.Envelope
		if json.Unmarshal(raw, &in) == nil && c.Handler != nil {
			for _, env := range in {
				c.Handler(env)
			}
		}
		if wait := c.pollMinWait() - time.Since(iterStart); wait > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-c.kick:
				return errKicked
			case <-time.After(wait):
			}
		}
	}
	return ctx.Err()
}

// Register exchanges a one-time token for a server credential.
func Register(ctx context.Context, panelURL, token, version string, host agentproto.HostInfo, httpc *http.Client) (*agentproto.RegisterResponse, error) {
	if httpc == nil {
		httpc = &http.Client{Timeout: 30 * time.Second}
	}
	body, _ := json.Marshal(agentproto.RegisterRequest{Token: token, AgentVersion: version, Host: host})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, panelURL+"/api/agent/v1/register", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("registration failed: HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var out agentproto.RegisterResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// panelBase is the panel's base URL, from the agent endpoints in the config.
func (c *Conn) panelBase() string {
	ws, poll := c.endpoints()
	if poll != "" {
		return strings.TrimSuffix(poll, "/api/agent/v1/poll")
	}
	u := strings.TrimSuffix(ws, "/api/agent/v1/ws")
	if strings.HasPrefix(u, "wss://") {
		return "https://" + strings.TrimPrefix(u, "wss://")
	}
	return "http://" + strings.TrimPrefix(u, "ws://")
}

// FetchGeo downloads a geo database (geoip.dat / geosite.dat) from the panel;
// see GeoFetch. While the panel is still downloading it the request is
// repeated until ctx ends.
func (c *Conn) FetchGeo(ctx context.Context, name, have string) ([]byte, string, error) {
	for {
		data, sha, err := c.fetchGeoOnce(ctx, name, have)
		if !errors.Is(err, errGeoPending) {
			return data, sha, err
		}
		select {
		case <-ctx.Done():
			return nil, "", fmt.Errorf("%w (%v)", errGeoPending, ctx.Err())
		case <-time.After(5 * time.Second):
		}
	}
}

func (c *Conn) fetchGeoOnce(ctx context.Context, name, have string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.panelBase()+"/api/agent/v1/geodata/"+name, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Authorization", c.authHeader())
	if have != "" {
		req.Header.Set("If-None-Match", `"`+have+`"`)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		return nil, have, nil
	case resp.StatusCode == http.StatusOK:
		data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
		if err != nil {
			return nil, "", err
		}
		return data, resp.Header.Get("X-Checksum-Sha256"), nil
	case resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get("Retry-After") != "":
		return nil, "", errGeoPending
	}
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if json.Unmarshal(body, &e) == nil && e.Error.Message != "" {
		return nil, "", fmt.Errorf("panel: %s", e.Error.Message)
	}
	return nil, "", fmt.Errorf("panel: HTTP %d", resp.StatusCode)
}
