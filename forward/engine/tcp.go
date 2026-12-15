package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"time"

	"golang.org/x/time/rate"
)

func (r *rule) acceptLoop(ln net.Listener, offset int) {
	defer r.wg.Done()
	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if r.listenCtx.Err() != nil || isClosed(err) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			// temporary resource exhaustion: back off
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay < time.Second {
				delay *= 2
			}
			time.Sleep(delay)
			continue
		}
		delay = 0
		if !r.allowed(c.RemoteAddr()) || r.quotaExhausted() {
			c.Close()
			continue
		}
		if lim := r.spec.ConnLimit; lim > 0 && r.conns.Load() >= int64(lim) {
			c.Close()
			continue
		}
		r.conns.Add(1)
		r.newConns.Add(1)
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer r.conns.Add(-1)
			r.handleTCP(c, offset)
		}()
	}
}

func (r *rule) handleTCP(client net.Conn, offset int) {
	defer client.Close()
	timeout := time.Duration(r.spec.ConnectTimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	var upstream net.Conn
	tried := map[string]bool{}
	for attempt := 0; attempt < 3; attempt++ {
		t := r.lbs[0].PickOrFallback(client.RemoteAddr().String())
		if t == nil || tried[t.Addr] {
			break
		}
		tried[t.Addr] = true
		ctx, cancel := context.WithTimeout(r.ctx, timeout)
		start := time.Now()
		c, err := r.eng.Dial(ctx, "tcp", targetAddr(t.Addr, offset))
		cancel()
		if err != nil {
			// passive health: count connect failures
			t.Report(false, 0, r.healthCfg())
			continue
		}
		if !r.spec.HealthCheck.Enabled {
			t.Report(true, time.Since(start), r.healthCfg())
		}
		t.Acquire()
		defer t.Release()
		upstream = c
		break
	}
	if upstream == nil {
		return
	}
	defer upstream.Close()
	if r.spec.ProxyProtocol > 0 {
		if err := writeProxyHeader(upstream, r.spec.ProxyProtocol, client.RemoteAddr(), client.LocalAddr()); err != nil {
			return
		}
	}
	idle := time.Duration(r.spec.IdleTimeoutSec) * time.Second
	if idle <= 0 {
		idle = 5 * time.Minute
	}
	done := make(chan struct{}, 2)
	go func() {
		r.pipe(upstream, client, r.upLim, &r.up, idle)
		closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		r.pipe(client, upstream, r.downLim, &r.down, idle)
		closeWrite(client)
		done <- struct{}{}
	}()
	select {
	case <-done:
		// wait briefly for the other direction (half close), then tear down
		select {
		case <-done:
		case <-time.After(idle):
		case <-r.ctx.Done():
		}
	case <-r.ctx.Done():
	}
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(interface{ CloseWrite() error }); ok {
		tc.CloseWrite()
	}
}

type counter interface{ Add(int64) int64 }

// pipe copies src → dst with idle timeout, rate limiting, accounting and quota.
func (r *rule) pipe(dst, src net.Conn, lim *rate.Limiter, cnt counter, idle time.Duration) {
	buf := make([]byte, 32<<10)
	for {
		src.SetReadDeadline(time.Now().Add(idle))
		n, err := src.Read(buf)
		if n > 0 {
			if lim != nil {
				if werr := waitN(r.ctx, lim, n); werr != nil {
					return
				}
			}
			dst.SetWriteDeadline(time.Now().Add(idle))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
			cnt.Add(int64(n))
			r.consume(int64(n))
			if r.quotaExhausted() {
				return
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !isClosed(err) {
				var ne net.Error
				if !(errors.As(err, &ne) && ne.Timeout()) {
					slog.Debug("forward read error", "rule", r.spec.ID, "err", err)
				}
			}
			return
		}
	}
}

func waitN(ctx context.Context, lim *rate.Limiter, n int) error {
	burst := lim.Burst()
	if burst <= 0 {
		return errors.New("rate limiter burst is zero")
	}
	for n > 0 {
		k := n
		if k > burst {
			k = burst
		}
		if err := lim.WaitN(ctx, k); err != nil {
			return err
		}
		n -= k
	}
	return nil
}

func isClosed(err error) bool { return errors.Is(err, net.ErrClosed) }

var proxyV2Sig = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// writeProxyHeader writes a PROXY protocol v1 or v2 header.
func writeProxyHeader(w io.Writer, version int, src, dst net.Addr) error {
	sa, ok1 := src.(*net.TCPAddr)
	da, ok2 := dst.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return errors.New("proxy protocol requires TCP addresses")
	}
	sip, _ := netip.AddrFromSlice(sa.IP)
	dip, _ := netip.AddrFromSlice(da.IP)
	sip, dip = sip.Unmap(), dip.Unmap()
	if version == 1 {
		fam := "TCP4"
		if sip.Is6() || dip.Is6() {
			fam = "TCP6"
			if sip.Is4() {
				sip = netip.AddrFrom16(sip.As16())
			}
			if dip.Is4() {
				dip = netip.AddrFrom16(dip.As16())
			}
		}
		line := "PROXY " + fam + " " + sip.String() + " " + dip.String() + " " + strconv.Itoa(sa.Port) + " " + strconv.Itoa(da.Port) + "\r\n"
		_, err := io.WriteString(w, line)
		return err
	}
	hdr := append([]byte{}, proxyV2Sig...)
	hdr = append(hdr, 0x21) // v2, PROXY
	if sip.Is4() && dip.Is4() {
		hdr = append(hdr, 0x11) // AF_INET, STREAM
		hdr = binary.BigEndian.AppendUint16(hdr, 12)
		s4, d4 := sip.As4(), dip.As4()
		hdr = append(hdr, s4[:]...)
		hdr = append(hdr, d4[:]...)
	} else {
		hdr = append(hdr, 0x21) // AF_INET6, STREAM
		hdr = binary.BigEndian.AppendUint16(hdr, 36)
		s16, d16 := sip.As16(), dip.As16()
		hdr = append(hdr, s16[:]...)
		hdr = append(hdr, d16[:]...)
	}
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(sa.Port))
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(da.Port))
	_, err := w.Write(hdr)
	return err
}
