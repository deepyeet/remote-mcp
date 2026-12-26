package docstore

import (
	"testing"
	"time"
)

// U3.4 B1: the corpus-reconcile grant set is principal-scoped,
// expiry-aware, sorted, and truncation is explicit.
func TestGrantedArtifactIDs(t *testing.T) {
	s, _, clock := openTemp(t, Config{})
	a1 := mustPut(t, s, alice, []byte("alice one"), RetentionOrigin)
	a2 := mustPut(t, s, alice, []byte("alice two"), RetentionReadCache)
	b1 := mustPut(t, s, bob, []byte("bob one"), RetentionOrigin)

	ids, truncated, err := s.GrantedArtifactIDs(alice, 20000)
	if err != nil || truncated {
		t.Fatalf("GrantedArtifactIDs: %v truncated=%v", err, truncated)
	}
	if len(ids) != 2 {
		t.Fatalf("alice grants = %v, want her 2 only (not bob %s)", ids, b1.ArtifactID)
	}
	for _, id := range ids {
		if id == b1.ArtifactID {
			t.Fatalf("bob artifact leaked into alice grant set")
		}
	}
	if ids[0] > ids[1] {
		t.Fatalf("grant set not sorted: %v", ids)
	}
	_ = a1
	// Cap truncates explicitly, never silently.
	ids, truncated, err = s.GrantedArtifactIDs(alice, 1)
	if err != nil || !truncated || len(ids) != 1 {
		t.Fatalf("capped grants = %v truncated=%v err=%v", ids, truncated, err)
	}
	// Expired read_cache grant drops out of the set.
	clock.Advance(48 * time.Hour)
	ids, _, err = s.GrantedArtifactIDs(alice, 20000)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if id == a2.ArtifactID {
			t.Fatalf("expired grant %s still in set %v", id, ids)
		}
	}
	// Deleted grant drops out even though bob keeps the blob.
	if _, err := s.Delete(alice, a1.ArtifactID, a1.ArtifactID); err != nil {
		t.Fatalf("delete: %v", err)
	} else {
		ids, _, _ = s.GrantedArtifactIDs(alice, 20000)
		for _, id := range ids {
			if id == a1.ArtifactID {
				t.Fatalf("deleted grant still in set %v", ids)
			}
		}
	}
}
