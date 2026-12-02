package agent

import (
	"testing"
	"time"
)

// TestSpoolDropsForeignBatches: batches written under an earlier
// registration (another server id) are dropped instead of being resent
// forever ahead of the current ones.
func TestSpoolDropsForeignBatches(t *testing.T) {
	dir := t.TempDir()
	old, err := OpenSpool(dir, "srv_old", "boot1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Write(nil, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	cur, err := OpenSpool(dir, "srv_new", "boot2")
	if err != nil {
		t.Fatal(err)
	}
	b, err := cur.Write(nil, time.Now(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p := cur.Pending(50)
	if len(p) != 1 || p[0].BatchID != b.BatchID {
		t.Fatalf("pending: %+v", p)
	}
	if cur.Count() != 1 {
		t.Fatalf("foreign batch kept: %d files", cur.Count())
	}
}
