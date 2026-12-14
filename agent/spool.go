package agent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agentproto"
)

// Spool is the local persistent traffic buffer. Every batch is fsync'ed to
// disk before it is sent and removed only after the panel acknowledges it,
// so agent restarts and disconnections never lose acknowledged-less data.
type Spool struct {
	dir      string
	serverID string
	bootID   string
	mu       sync.Mutex
	seq      int64
	maxFiles int
}

// OpenSpool opens (or creates) the spool directory.
func OpenSpool(dir, serverID, bootID string) (*Spool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Spool{dir: dir, serverID: serverID, bootID: bootID, maxFiles: 50000}
	if b, err := os.ReadFile(filepath.Join(dir, "seq")); err == nil {
		s.seq, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	return s, nil
}

// Write persists a new batch with the next sequence number.
func (s *Spool) Write(items []agentproto.TrafficItem, start, end time.Time) (*agentproto.TrafficBatch, error) {
	return s.WriteBatch(items, nil, nil, start, end)
}

// WriteBatch persists counters, traffic-monitor items and per-IP traffic as one batch.
func (s *Spool) WriteBatch(items []agentproto.TrafficItem, monitor []agentproto.MonitorItem, ips []agentproto.IPItem, start, end time.Time) (*agentproto.TrafficBatch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	b := &agentproto.TrafficBatch{BatchID: fmt.Sprintf("%s:%s:%d", s.serverID, s.bootID, s.seq), Seq: s.seq,
		PeriodStart: start.UTC(), PeriodEnd: end.UTC(), Items: items, Monitor: monitor, IPs: ips}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	if err := writeSync(filepath.Join(s.dir, fmt.Sprintf("%020d.json", s.seq)), raw); err != nil {
		s.seq--
		return nil, err
	}
	if err := writeSync(filepath.Join(s.dir, "seq"), []byte(strconv.FormatInt(s.seq, 10))); err != nil {
		return nil, err
	}
	s.enforceLimit()
	return b, nil
}

// enforceLimit merges the oldest batches when the spool grows beyond maxFiles
// (very long panel outages), keeping the totals.
func (s *Spool) enforceLimit() {
	files := s.files()
	if len(files) <= s.maxFiles {
		return
	}
	merge := files[:len(files)-s.maxFiles+1]
	agg := map[string]*agentproto.TrafficItem{}
	mon := map[string]*agentproto.MonitorItem{}
	ips := map[string]*agentproto.IPItem{}
	var start, end time.Time
	for _, f := range merge {
		b, err := s.read(f)
		if err != nil {
			continue
		}
		if start.IsZero() || b.PeriodStart.Before(start) {
			start = b.PeriodStart
		}
		if b.PeriodEnd.After(end) {
			end = b.PeriodEnd
		}
		for _, it := range b.Monitor {
			k := fmt.Sprintf("%s|%s|%d|%s", it.Identity, it.Host, it.Port, it.Network)
			if a, ok := mon[k]; ok {
				a.Up += it.Up
				a.Down += it.Down
				a.Conns += it.Conns
			} else {
				c := it
				mon[k] = &c
			}
		}
		for _, it := range b.IPs {
			k := it.Identity + "|" + it.IP
			if a, ok := ips[k]; ok {
				a.Up += it.Up
				a.Down += it.Down
			} else {
				c := it
				ips[k] = &c
			}
		}
		for _, it := range b.Items {
			k := it.Kind + "|" + it.ID
			if a, ok := agg[k]; ok {
				a.Up += it.Up
				a.Down += it.Down
				a.Conns += it.Conns
			} else {
				c := it
				agg[k] = &c
			}
		}
	}
	keep := merge[len(merge)-1]
	kb, err := s.read(keep)
	if err != nil {
		return
	}
	kb.Items = kb.Items[:0]
	for _, v := range agg {
		kb.Items = append(kb.Items, *v)
	}
	kb.Monitor = kb.Monitor[:0]
	for _, v := range mon {
		kb.Monitor = append(kb.Monitor, *v)
	}
	kb.IPs = kb.IPs[:0]
	for _, v := range ips {
		kb.IPs = append(kb.IPs, *v)
	}
	kb.PeriodStart, kb.PeriodEnd = start, end
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	kb.BatchID = fmt.Sprintf("%s:%s-m%s:%d", s.serverID, s.bootID, hex.EncodeToString(rnd[:]), kb.Seq)
	raw, _ := json.Marshal(kb)
	if writeSync(filepath.Join(s.dir, keep), raw) == nil {
		for _, f := range merge[:len(merge)-1] {
			os.Remove(filepath.Join(s.dir, f))
		}
	}
}

func (s *Spool) files() []string {
	ents, _ := os.ReadDir(s.dir)
	var out []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".json") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func (s *Spool) read(name string) (*agentproto.TrafficBatch, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return nil, err
	}
	var b agentproto.TrafficBatch
	return &b, json.Unmarshal(raw, &b)
}

// Pending returns unacknowledged batches oldest first (at most n).
func (s *Spool) Pending(n int) []*agentproto.TrafficBatch {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*agentproto.TrafficBatch
	for _, f := range s.files() {
		b, err := s.read(f)
		if err != nil {
			os.Remove(filepath.Join(s.dir, f)) // corrupt partial write
			continue
		}
		if s.serverID != "" && !strings.HasPrefix(b.BatchID, s.serverID+":") {
			// written before this agent was registered again (a new panel or
			// server): the panel cannot book it and would hold up the rest
			os.Remove(filepath.Join(s.dir, f))
			continue
		}
		out = append(out, b)
		if len(out) >= n {
			break
		}
	}
	return out
}

// Count returns the number of pending batches.
func (s *Spool) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.files())
}

// Ack removes an acknowledged batch and returns it if it existed on disk.
func (s *Spool) Ack(batchID string) *agentproto.TrafficBatch {
	i := strings.LastIndexByte(batchID, ':')
	if i < 0 {
		return nil
	}
	seq, err := strconv.ParseInt(batchID[i+1:], 10, 64)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := filepath.Join(s.dir, fmt.Sprintf("%020d.json", seq))
	if b, err := s.read(filepath.Base(p)); err == nil && b.BatchID == batchID {
		if os.Remove(p) == nil {
			return b
		}
	}
	return nil
}

func writeSync(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
