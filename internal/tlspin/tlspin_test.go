package tlspin

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// A generated certificate is recognised as self-signed, and its pin is what a
// client sees on a TLS connection to a server using it.
func TestGenerateAndPin(t *testing.T) {
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	pin, err := Generate(cf, kf, []string{"127.0.0.1", "panel.example.com"}, 10)
	if err != nil || !strings.HasPrefix(pin, "sha256//") {
		t.Fatalf("generate: %q %v", pin, err)
	}
	if got, err := SelfSignedPin(cf); err != nil || got != pin {
		t.Fatalf("self-signed pin: %q %v", got, err)
	}
	if CachedSelfSignedPin(cf) != pin {
		t.Fatal("cached pin differs")
	}
	cert, err := tls.LoadX509KeyPair(cf, kf)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	conn, err := tls.Dial("tcp", strings.TrimPrefix(srv.URL, "https://"), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // reading the presented cert
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if Pin(conn.ConnectionState().PeerCertificates[0]) != pin {
		t.Fatal("served certificate has another pin")
	}
}
