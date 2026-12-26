package worker

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// U3.4 B1: corpus_grants rides only principal-scoped corpus
// frames, bounded and well-formed; an empty set serializes
// (authoritative purge-all), absence stays absent.
func TestCorpusGrantsFrameGate(t *testing.T) {
	grants := []string{"sha256:" + strings.Repeat("a", 64)}
	base := RequestFrame{
		Proto: ProtoVersion, Type: "request", RequestID: "sync_12345678",
		Tool: "document_search", Slot: "light",
		Args:          json.RawMessage("{\"scope\":\"corpus\",\"query\":\"needle\"}"),
		DeadlineMs:    5000,
		PrincipalHash: strings.Repeat("a", 64),
		CorpusGrants:  &grants,
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid corpus frame: %v", err)
	}
	empty := []string{}
	base.CorpusGrants = &empty
	raw, err := json.Marshal(base)
	if err != nil || !strings.Contains(string(raw), "\"corpus_grants\":[]") {
		t.Fatalf("empty grant set must serialize: %s %v", raw, err)
	}
	bad := base
	bad.Tool = "document_inspect"
	bad.Args = json.RawMessage("{\"source\":\"sha256:" + strings.Repeat("a", 64) + "\"}")
	if err := bad.Validate(); err == nil {
		t.Fatal("corpus_grants on non-corpus tool accepted")
	}
	bad = base
	bad.PrincipalHash = ""
	if err := bad.Validate(); err == nil {
		t.Fatal("corpus_grants without principal_hash accepted")
	}
	dup := []string{grants[0], grants[0]}
	bad = base
	bad.CorpusGrants = &dup
	if err := bad.Validate(); err == nil {
		t.Fatal("duplicate corpus_grants accepted")
	}
	bad = base
	bad.Args = json.RawMessage("{\"scope\":\"document\",\"query\":\"needle\"}")
	if err := bad.Validate(); err == nil {
		t.Fatal("corpus_grants on non-corpus search accepted")
	}
	// Truncated means an exactly-cap-sized prefix: the flag
	// alone, or with a short list, is a broken frame.
	bad = base
	bad.CorpusGrants = nil
	bad.CorpusGrantsTruncated = true
	if err := bad.Validate(); err == nil {
		t.Fatal("corpus_grants_truncated without prefix accepted")
	}
	bad = base
	bad.CorpusGrants = &grants
	bad.CorpusGrantsTruncated = true
	if err := bad.Validate(); err == nil {
		t.Fatal("corpus_grants_truncated with short prefix accepted")
	}
	prefix := make([]string, 20000)
	for i := range prefix {
		prefix[i] = fmt.Sprintf("sha256:%064x", i)
	}
	good := base
	good.CorpusGrants = &prefix
	good.CorpusGrantsTruncated = true
	if err := good.Validate(); err != nil {
		t.Fatalf("truncated full prefix rejected: %v", err)
	}
}
