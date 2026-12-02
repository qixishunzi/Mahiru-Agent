package agent

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDownloadCountsBytesUntilTheTimeIsUp(t *testing.T) {
	chunk := make([]byte, 32<<10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 64; i++ { // 2 MiB per request, then the client asks again
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	d := (&net.Dialer{}).DialContext
	n, took, err := download(context.Background(), d, srv.URL, 4, 500*time.Millisecond)
	if err != nil || n < 2<<20 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if took < 400*time.Millisecond || took > 3*time.Second {
		t.Fatalf("took %s", took)
	}
}

func TestDownloadReportsARefusedSource(t *testing.T) {
	d := (&net.Dialer{}).DialContext
	n, _, err := download(context.Background(), d, "http://127.0.0.1:1/x", 1, 300*time.Millisecond)
	if n != 0 || err == nil {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestDownloadDoesNotCountErrorPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "too large", http.StatusForbidden)
	}))
	defer srv.Close()
	n, _, err := download(context.Background(), (&net.Dialer{}).DialContext, srv.URL, 2, 300*time.Millisecond)
	if n != 0 || err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("n=%d err=%v", n, err)
	}
}
