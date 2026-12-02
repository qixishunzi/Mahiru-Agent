package xrayrt

import (
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/qixishunzi/Mahiru-Agent/agent/limiter"
	"github.com/qixishunzi/Mahiru-Agent/agent/trafficmon"
)

// Traffic monitoring through real Xray: each finished user connection is
// booked under its destination with the bytes it carried; nothing is
// recorded while monitoring is off.
func TestEmbeddedXrayTrafficMonitor(t *testing.T) {
	org := origin()
	defer org.Close()
	u, _ := url.Parse(org.URL)
	originPort, _ := strconv.Atoi(u.Port())
	lim := limiter.New()
	SetAdmitter(lim.Admit)
	defer SetAdmitter(nil)
	rec := trafficmon.New(0)

	sp := freePort(t)
	const user, pass = "u.usr5.nod3", "mon-secret"
	srv := New()
	defer srv.Stop()
	if _, err := srv.Apply(socksServerConfig(sp, map[string]string{user: pass}), false); err != nil {
		t.Fatal(err)
	}

	// off: nothing is recorded
	if got, _, err := fetchSocks(sp, user, pass, org.URL, 50_000); err != nil || got != 50_000 {
		t.Fatalf("download: %d %v", got, err)
	}
	if items := rec.Take(); len(items) != 0 {
		t.Fatalf("recorded while off: %+v", items)
	}

	lim.SetRecorder(rec)
	for i := 0; i < 2; i++ {
		if got, _, err := fetchSocks(sp, user, pass, org.URL, 200_000); err != nil || got != 200_000 {
			t.Fatalf("download %d: %d %v", i, got, err)
		}
	}
	time.Sleep(300 * time.Millisecond) // connections close after the response
	items := rec.Take()
	if len(items) != 1 {
		t.Fatalf("want one destination, got %+v", items)
	}
	it := items[0]
	if it.Identity != user || it.Host != "127.0.0.1" || it.Port != originPort || it.Network != "tcp" || it.Conns != 2 {
		t.Fatalf("item: %+v", it)
	}
	if it.Down < 400_000 || it.Up <= 0 {
		t.Fatalf("bytes not counted: %+v", it)
	}
	if again := rec.Take(); len(again) != 0 {
		t.Fatalf("take must reset: %+v", again)
	}

	// switched off again: nothing more
	lim.SetRecorder(nil)
	if _, _, err := fetchSocks(sp, user, pass, org.URL, 10_000); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if items := rec.Take(); len(items) != 0 {
		t.Fatalf("recorded after switching off: %+v", items)
	}
}
