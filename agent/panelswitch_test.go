package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testConn(t *testing.T, base string) *Conn {
	t.Helper()
	ws, poll := panelEndpoints(base)
	cfg := &Config{PanelURL: base, ServerID: "srv_1", Credential: "cred", WSURL: ws, PollURL: poll}
	if err := cfg.Save(filepath.Join(t.TempDir(), "agent.json")); err != nil {
		t.Fatal(err)
	}
	c, err := NewConn(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPanelEndpoints(t *testing.T) {
	ws, poll := panelEndpoints("https://agent.example.com/")
	if ws != "wss://agent.example.com/api/agent/v1/ws" || poll != "https://agent.example.com/api/agent/v1/poll" {
		t.Fatalf("%s %s", ws, poll)
	}
	for _, bad := range []string{"ftp://x", "https://x/path", "https://u:p@x", "agent.example.com"} {
		if ValidPanelURL(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSwitchPanel(t *testing.T) {
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/v1/ping" {
			http.NotFound(w, r)
			return
		}
		auth = r.Header.Get("Authorization")
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c := testConn(t, "http://old.example:8080")
	res, err := c.SwitchPanel(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if auth != "Mahiru-Agent srv_1:cred" || res["changed"] != true {
		t.Fatalf("probe auth %q, result %v", auth, res)
	}
	reloaded, err := LoadConfig(c.cfg.path)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.PanelURL != srv.URL || !strings.HasSuffix(reloaded.PollURL, "/api/agent/v1/poll") ||
		len(reloaded.FallbackPanelURLs) != 1 || reloaded.FallbackPanelURLs[0] != "http://old.example:8080" {
		t.Fatalf("saved config %+v", reloaded)
	}
	// connecting through the new address ends the trial
	c.markUp()
	if c.trial != nil {
		t.Fatal("trial not cleared")
	}
}

func TestSwitchPanelRefusesUnreachable(t *testing.T) {
	c := testConn(t, "http://old.example:8080")
	if _, err := c.SwitchPanel(context.Background(), "http://127.0.0.1:1"); err == nil {
		t.Fatal("an address that does not answer must be refused")
	}
	if c.cfg.PanelURL != "http://old.example:8080" {
		t.Fatalf("config changed: %s", c.cfg.PanelURL)
	}
}

func TestSwitchBackAfterTrial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer srv.Close()
	c := testConn(t, "http://old.example:8080")
	if _, err := c.SwitchPanel(context.Background(), srv.URL); err != nil {
		t.Fatal(err)
	}
	c.afterFailure() // within the trial: nothing happens yet
	if c.cfg.PanelURL != srv.URL {
		t.Fatal("switched back too early")
	}
	c.trial.until = time.Now().Add(-time.Second)
	c.afterFailure()
	if c.cfg.PanelURL != "http://old.example:8080" || len(c.cfg.FallbackPanelURLs) != 0 || c.trial != nil {
		t.Fatalf("not restored: %+v", c.cfg)
	}
}

func TestFallbackRotation(t *testing.T) {
	c := testConn(t, "https://new.example")
	c.cfg.FallbackPanelURLs = []string{"https://old.example"}
	for i := 0; i < rotateAfter; i++ {
		c.afterFailure()
	}
	if _, poll := c.endpoints(); poll != "https://old.example/api/agent/v1/poll" {
		t.Fatalf("not rotated to the fallback: %s", poll)
	}
	for i := 0; i < rotateAfter; i++ {
		c.afterFailure()
	}
	if _, poll := c.endpoints(); poll != "https://new.example/api/agent/v1/poll" {
		t.Fatalf("not rotated back: %s", poll)
	}
}
