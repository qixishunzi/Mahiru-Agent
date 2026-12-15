package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
	"github.com/qixishunzi/Mahiru-Agent/balancer"
)

type udpSession struct {
	upstream *net.UDPConn
	target   *balancer.Target
	last     time.Time
	mu       sync.Mutex
	once     sync.Once
}

func (s *udpSession) closeUp() {
	s.once.Do(func() {
		s.upstream.Close()
	})
}

func (r *rule) udpLoop(ln *net.UDPConn, offset int) {
	defer r.wg.Done()
	sessions := map[string]*udpSession{}
	var mu sync.Mutex
	removeSession := func(key string, s *udpSession) {
		s.closeUp()
		mu.Lock()
		if sessions[key] == s {
			delete(sessions, key)
		}
		mu.Unlock()
	}
	idle := time.Duration(r.spec.IdleTimeoutSec) * time.Second
	if idle <= 0 || idle > 5*time.Minute {
		idle = 60 * time.Second
	}
	// reaper
	go func() {
		t := time.NewTicker(idle / 2)
		defer t.Stop()
		for {
			select {
			case <-r.ctx.Done():
				mu.Lock()
				for k, s := range sessions {
					s.closeUp()
					delete(sessions, k)
				}
				mu.Unlock()
				return
			case <-t.C:
				now := time.Now()
				mu.Lock()
				for k, s := range sessions {
					s.mu.Lock()
					stale := now.Sub(s.last) > idle
					s.mu.Unlock()
					if stale {
						s.closeUp()
						delete(sessions, k)
					}
				}
				mu.Unlock()
			}
		}
	}()
	buf := make([]byte, 64<<10)
	for {
		n, src, err := ln.ReadFromUDP(buf)
		if err != nil {
			if r.listenCtx.Err() != nil || isClosed(err) {
				return
			}
			continue
		}
		if !r.allowed(src) || r.quotaExhausted() {
			continue
		}
		key := src.String()
		mu.Lock()
		s := sessions[key]
		if s == nil {
			if lim := r.spec.ConnLimit; lim > 0 && r.conns.Load() >= int64(lim) {
				mu.Unlock()
				continue
			}
			t := r.lbs[0].PickOrFallback(key)
			if t == nil {
				mu.Unlock()
				continue
			}
			ua, err := net.ResolveUDPAddr("udp", targetAddr(t.Addr, offset))
			if err != nil {
				mu.Unlock()
				continue
			}
			up, err := net.DialUDP("udp", nil, ua)
			if err != nil {
				t.Report(false, 0, r.healthCfg())
				mu.Unlock()
				continue
			}
			if !r.spec.HealthCheck.Enabled {
				t.Report(true, 0, r.healthCfg())
			}
			s = &udpSession{upstream: up, target: t, last: time.Now()}
			sessions[key] = s
			r.conns.Add(1)
			r.newConns.Add(1)
			t.Acquire()
			r.wg.Add(1)
			go func(s *udpSession, client *net.UDPAddr, key string) {
				defer r.wg.Done()
				defer r.conns.Add(-1)
				defer s.target.Release()
				defer removeSession(key, s)
				rb := make([]byte, 64<<10)
				for {
					s.upstream.SetReadDeadline(time.Now().Add(idle))
					m, err := s.upstream.Read(rb)
					if err != nil || r.quotaExhausted() {
						return
					}
					if r.downLim != nil {
						wctx, wcancel := context.WithTimeout(r.ctx, 2*time.Second)
						werr := waitN(wctx, r.downLim, m)
						wcancel()
						if werr != nil {
							if r.ctx.Err() != nil {
								return
							}
							continue
						}
					}
					if _, err := ln.WriteToUDP(rb[:m], client); err != nil {
						return
					}
					r.down.Add(int64(m))
					r.consume(int64(m))
					s.mu.Lock()
					s.last = time.Now()
					s.mu.Unlock()
					if r.quotaExhausted() {
						return
					}
				}
			}(s, src, key)
		}
		mu.Unlock()
		if r.upLim != nil {
			wctx, wcancel := context.WithTimeout(r.listenCtx, 2*time.Second)
			werr := waitN(wctx, r.upLim, n)
			wcancel()
			if werr != nil {
				if r.listenCtx.Err() != nil || r.ctx.Err() != nil {
					return
				}
				continue
			}
		}
		if _, err := s.upstream.Write(buf[:n]); err == nil {
			r.up.Add(int64(n))
			r.consume(int64(n))
			s.mu.Lock()
			s.last = time.Now()
			s.mu.Unlock()
		} else {
			removeSession(key, s)
		}
	}
}

func (r *rule) healthCfg() balancer.HealthConfig {
	hc := r.spec.HealthCheck
	return balancer.HealthConfig{
		Rise:     hc.Rise,
		Fall:     hc.Fall,
		Cooldown: time.Duration(hc.CooldownSec) * time.Second,
		Passive:  !hc.Enabled,
	}
}

// healthLoop actively probes targets.
func (r *rule) healthLoop() {
	hc := r.spec.HealthCheck
	interval := time.Duration(hc.IntervalSec) * time.Second
	if interval < 2*time.Second {
		interval = 10 * time.Second
	}
	timeout := time.Duration(hc.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	probe := func() {
		var results []agentproto.HealthResult
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, t := range r.targets {
			wg.Add(1)
			go func(t *balancer.Target) {
				defer wg.Done()
				start := time.Now()
				err := r.probe(t.Addr, timeout)
				lat := time.Since(start)
				changed := t.Report(err == nil, lat, r.healthCfg())
				res := agentproto.HealthResult{TargetKind: "forward_target", TargetID: r.spec.ID + "|" + t.Addr, OK: err == nil,
					LatencyMs: int(lat.Milliseconds()), At: time.Now().UTC()}
				if err != nil {
					res.Error = err.Error()
					res.LatencyMs = 0
					res.LossPct = 100
				}
				if changed || err != nil || time.Now().Unix()%6 == 0 {
					mu.Lock()
					results = append(results, res)
					mu.Unlock()
				}
			}(t)
		}
		wg.Wait()
		if len(results) > 0 && r.eng.OnHealth != nil {
			r.eng.OnHealth(results)
		}
	}
	probe()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-r.listenCtx.Done():
			return
		case <-t.C:
			probe()
		}
	}
}

// probe performs a real connection check of the configured kind.
func (r *rule) probe(addr string, timeout time.Duration) error {
	hc := r.spec.HealthCheck
	ctx, cancel := context.WithTimeout(r.listenCtx, timeout)
	defer cancel()
	switch hc.Kind {
	case "", "tcp":
		c, err := r.eng.Dial(ctx, "tcp", addr)
		if err != nil {
			return err
		}
		return c.Close()
	case "udp":
		c, err := r.eng.Dial(ctx, "udp", addr)
		if err != nil {
			return err
		}
		defer c.Close()
		if hc.UDPPayload == "" {
			return nil // without a protocol specific payload only socket creation can be checked
		}
		payload, err := hex.DecodeString(hc.UDPPayload)
		if err != nil {
			return fmt.Errorf("invalid udp payload")
		}
		c.SetDeadline(time.Now().Add(timeout))
		if _, err := c.Write(payload); err != nil {
			return err
		}
		b := make([]byte, 2048)
		_, err = c.Read(b)
		return err
	case "http", "https":
		u, err := url.Parse(hc.URL)
		if err != nil || u.Host == "" {
			u = &url.URL{Scheme: hc.Kind, Host: addr, Path: "/"}
		}
		c, err := r.eng.Dial(ctx, "tcp", addr)
		if err != nil {
			return err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(timeout))
		if hc.Kind == "https" {
			tc := tls.Client(c, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
			if err := tc.HandshakeContext(ctx); err != nil {
				return err
			}
			c = tc
		}
		path := u.RequestURI()
		if path == "" {
			path = "/"
		}
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mahiru-HealthCheck\r\nConnection: close\r\n\r\n", path, u.Host)
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			return err
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			return fmt.Errorf("malformed HTTP response")
		}
		want := hc.ExpectStatus
		if want == 0 {
			if parts[1][0] == '2' || parts[1][0] == '3' {
				return nil
			}
			return fmt.Errorf("HTTP status %s", parts[1])
		}
		if parts[1] != fmt.Sprint(want) {
			return fmt.Errorf("HTTP status %s, want %d", parts[1], want)
		}
		return nil
	}
	return fmt.Errorf("unsupported health check kind %q", hc.Kind)
}
