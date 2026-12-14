package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Xray's geoip:/geosite: rules read geoip.dat / geosite.dat. The agent does
// not ship them: when a configuration uses such rules it fetches the files
// from the panel (which keeps one cached copy for all servers) into the data
// directory and points the embedded Xray at it.

// assetEnv is where Xray looks for geo databases ("xray.location.asset").
const assetEnv = "XRAY_LOCATION_ASSET"

// GeoFetch downloads a geo database from the panel. With have set (the
// SHA-256 of the local copy) it returns nil data when the panel's copy is the
// same; sha is the panel's checksum of the returned data.
type GeoFetch func(ctx context.Context, name, have string) (data []byte, sha string, err error)

// GeoDir is where geo databases are kept: $XRAY_LOCATION_ASSET when the
// operator set it, otherwise <data dir>/geo.
func GeoDir(dataDir string) string {
	if v := os.Getenv(assetEnv); v != "" {
		return v
	}
	if v := os.Getenv("xray.location.asset"); v != "" {
		return v
	}
	return filepath.Join(dataDir, "geo")
}

// useGeoDir makes the embedded Xray read geo databases from GeoDir.
func useGeoDir(dataDir string) {
	if os.Getenv(assetEnv) == "" && os.Getenv("xray.location.asset") == "" {
		os.Setenv(assetEnv, GeoDir(dataDir))
	}
}

// geoNeeds lists the geo databases a rendered configuration refers to.
func geoNeeds(cfg []byte) []string {
	var needIP, needSite bool
	check := func(raw string) {
		d := strings.TrimPrefix(raw, "!")
		if strings.HasPrefix(d, "geoip:") {
			needIP = true
		}
		if strings.HasPrefix(d, "geosite:") {
			needSite = true
		}
	}
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			check(t)
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for k, e := range t {
				check(k)
				walk(e)
			}
		}
	}
	var parsed any
	if json.Unmarshal(cfg, &parsed) == nil {
		walk(parsed)
	} else {
		needIP = bytes.Contains(cfg, []byte(`"geoip:`)) || bytes.Contains(cfg, []byte(`"!geoip:`))
		needSite = bytes.Contains(cfg, []byte(`"geosite:`)) || bytes.Contains(cfg, []byte(`"!geosite:`))
	}
	var out []string
	if needIP {
		out = append(out, "geoip.dat")
	}
	if needSite {
		out = append(out, "geosite.dat")
	}
	return out
}

// geoCache remembers when each database was last checked with the panel, so
// a burst of applies does not ask for it every time.
type geoCache struct {
	mu      sync.Mutex
	checked map[string]time.Time
}

const geoRecheck = 6 * time.Hour

// ensureGeo makes sure the geo databases cfg needs are present (and, at most
// every few hours, current). A missing file that cannot be fetched fails the
// apply with a clear message; an outdated one that cannot be refreshed is
// kept.
func (a *Applier) ensureGeo(ctx context.Context, cfg []byte) error {
	need := geoNeeds(cfg)
	if len(need) == 0 {
		return nil
	}
	dir := GeoDir(a.DataDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	a.geo.mu.Lock()
	defer a.geo.mu.Unlock()
	if a.geo.checked == nil {
		a.geo.checked = map[string]time.Time{}
	}
	for _, name := range need {
		p := filepath.Join(dir, name)
		have := fileSHA256(p)
		if have != "" && time.Since(a.geo.checked[name]) < geoRecheck {
			continue
		}
		if a.Geo == nil {
			if have == "" {
				return fmt.Errorf("%s is needed by geoip:/geosite: rules; put it in %s", name, dir)
			}
			continue
		}
		fctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		data, sha, err := a.Geo(fctx, name, have)
		cancel()
		if err != nil {
			if have != "" {
				slog.Warn("geo database not refreshed; keeping the current copy", "file", name, "err", err)
				continue
			}
			return fmt.Errorf("%s is needed by geoip:/geosite: rules but could not be fetched from the panel: %w", name, err)
		}
		a.geo.checked[name] = time.Now()
		if data == nil {
			continue
		}
		sum := sha256.Sum256(data)
		if sha != "" && hex.EncodeToString(sum[:]) != sha {
			return fmt.Errorf("%s: checksum mismatch", name)
		}
		if err := writeAtomic(p, data); err != nil {
			return err
		}
		slog.Info("geo database updated", "file", name, "bytes", len(data))
	}
	return nil
}

func fileSHA256(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeAtomic(p string, data []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// errGeoPending: the panel is still downloading the file; ask again shortly.
var errGeoPending = errors.New("the panel is still downloading it")
