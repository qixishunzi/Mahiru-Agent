package agent

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/qixishunzi/Mahiru-Agent/internal/tlspin"
)

// With a pin, the agent trusts a self-signed panel by exactly that key and
// refuses any other certificate.
func TestPanelPin(t *testing.T) {
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	pin, err := tlspin.Generate(cf, kf, []string{"127.0.0.1"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := tls.LoadX509KeyPair(cf, kf)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	get := func(c *Config) error {
		tc, err := TLSConfig(c)
		if err != nil {
			return err
		}
		resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: tc}}).Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(&Config{PanelPin: pin}); err != nil {
		t.Fatalf("pinned panel refused: %v", err)
	}
	if err := get(&Config{PanelPin: "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}); err == nil {
		t.Fatal("wrong pin accepted")
	}
	if err := get(&Config{}); err == nil {
		t.Fatal("self-signed panel accepted without a pin")
	}
}
