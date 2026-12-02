package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Moving from an https panel to plain http is refused before the credential
// is sent anywhere.
func TestSwitchPanelRefusesHTTPDowngrade(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	// srv.URL is loopback (allowed), so use a non-loopback http address for the refusal
	c := testConn(t, "https://panel.example")
	for _, target := range []string{"http://203.0.113.5:8080", "HTTP://panel.example", "http://evil.example"} {
		if _, err := c.SwitchPanel(context.Background(), target); err == nil || !strings.Contains(err.Error(), "plain http") {
			t.Errorf("%s: want a refusal, got %v", target, err)
		}
	}
	if c.cfg.PanelURL != "https://panel.example" || hits != 0 {
		t.Fatalf("config changed or probe sent: %s, %d", c.cfg.PanelURL, hits)
	}
	// a panel on the same machine may use http
	if _, err := c.SwitchPanel(context.Background(), srv.URL); err != nil || hits != 1 {
		t.Fatalf("loopback http refused: %v (probes %d)", err, hits)
	}
}

func TestAllowedDowngrade(t *testing.T) {
	ok := [][2]string{
		{"http://old.example:8080", "http://new.example:8080"}, // already http
		{"https://old.example", "https://new.example"},
		{"https://old.example", "http://127.0.0.1:8080"},
		{"https://old.example", "http://[::1]:8080"},
		{"https://old.example", "http://localhost:8080"},
	}
	for _, c := range ok {
		if err := allowedDowngrade(c[0], c[1]); err != nil {
			t.Errorf("%s -> %s refused: %v", c[0], c[1], err)
		}
	}
	if allowedDowngrade("https://old.example", "http://10.0.0.1") == nil {
		t.Error("https -> http accepted")
	}
}

// The probe does not follow redirects, so the credential is not carried to
// another (possibly plain http) address.
func TestProbeDoesNotFollowRedirect(t *testing.T) {
	var leaked string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("Authorization")
		w.Write([]byte(`{}`))
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer redir.Close()
	c := testConn(t, "http://old.example:8080")
	if err := c.probePanel(context.Background(), redir.URL); err == nil {
		t.Fatal("a redirecting address must not pass the probe")
	}
	if leaked != "" {
		t.Fatalf("credential followed the redirect: %q", leaked)
	}
}
