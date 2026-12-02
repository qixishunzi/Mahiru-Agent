package agent

import (
	"context"
	"testing"
)

// TestICMPRejectsOptions: only host names and addresses reach ping.
func TestICMPRejectsOptions(t *testing.T) {
	for _, h := range []string{"-f", "--flood", "a b", "1.1.1.1;id", "$(id)", ""} {
		if _, err := icmpPing(context.Background(), h, 1); err == nil {
			t.Fatalf("%q accepted", h)
		}
	}
}
