package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestGeoNeeds(t *testing.T) {
	cfg := []byte(`{"routing":{"rules":[{"domain":["geosite:openai"]},{"ip":["geoip:private"]}]}}`)
	if got := geoNeeds(cfg); len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	neg := []byte(`{"routing":{"rules":[{"domain":["!geosite:cn"],"ip":["!geoip:cn"]}]}}`)
	if got := geoNeeds(neg); len(got) != 2 || got[0] != "geoip.dat" || got[1] != "geosite.dat" {
		t.Fatalf("negated geo rules missed: %v", got)
	}
	hosts := []byte(`{"dns":{"hosts":{"geosite:category-ads-all":"127.0.0.1"}}}`)
	if got := geoNeeds(hosts); len(got) != 1 || got[0] != "geosite.dat" {
		t.Fatalf("dns.hosts geosite key missed: %v", got)
	}
	if got := geoNeeds([]byte(`{"routing":{"rules":[{"domain":["full:a.com"]}]}}`)); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestEnsureGeo(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(assetEnv, filepath.Join(dir, "geo"))
	data := []byte("geosite-data")
	sum := sha256.Sum256(data)
	calls := 0
	a := &Applier{DataDir: dir, Geo: func(_ context.Context, name, have string) ([]byte, string, error) {
		calls++
		if have == hex.EncodeToString(sum[:]) {
			return nil, have, nil
		}
		return data, hex.EncodeToString(sum[:]), nil
	}}
	cfg := []byte(`{"dns":{"servers":[{"domains":["geosite:cn"]}]}}`)
	if err := a.ensureGeo(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "geo", "geosite.dat")); string(b) != string(data) {
		t.Fatalf("file = %q", b)
	}
	// checked recently: no second request
	if err := a.ensureGeo(context.Background(), cfg); err != nil || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
	// a failing panel keeps the existing copy
	a.geo.checked = nil
	a.Geo = func(context.Context, string, string) ([]byte, string, error) { return nil, "", errors.New("down") }
	if err := a.ensureGeo(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	// but a missing file is an error
	os.Remove(filepath.Join(dir, "geo", "geosite.dat"))
	if err := a.ensureGeo(context.Background(), cfg); err == nil {
		t.Fatal("expected an error for a missing file")
	}
}
