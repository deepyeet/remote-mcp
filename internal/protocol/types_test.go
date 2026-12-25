package protocol

import "testing"

func TestCallerIdentityEmptyForUnknown(t *testing.T) {
	var nilCaller *Caller
	if got := nilCaller.Identity(); got != "" {
		t.Fatalf("nil caller identity %q, want empty", got)
	}
	for _, c := range []*Caller{
		{},
		{NodeName: "  ", UserLogin: " ", Tags: []string{"", " ", "tag:"}},
	} {
		if got := c.Identity(); got != "" {
			t.Fatalf("unknown caller %+v identity %q, want empty", c, got)
		}
	}
	cases := []struct {
		caller *Caller
		want   string
	}{
		{&Caller{Loopback: true}, "loopback"},
		{&Caller{NodeName: "vm.ts.net.", UserLogin: "owner@example.com"},
			"node:vm.ts.net|user:owner@example.com"},
		{&Caller{NodeName: "vm.ts.net"}, "node:vm.ts.net"},
		{&Caller{UserLogin: "owner@example.com"}, "user:owner@example.com"},
		{&Caller{Tags: []string{"tag:Muse", "tag:res-mcp", "tag:muse"}},
			"tag:muse,res-mcp"},
	}
	for _, tc := range cases {
		if got := tc.caller.Identity(); got != tc.want {
			t.Fatalf("identity %+v = %q, want %q", tc.caller, got, tc.want)
		}
	}
}

func TestCallerAllowedEdges(t *testing.T) {
	empty := &Caller{}
	for _, entry := range []string{
		"node:", "user:", "tag:", "node", "user", "tag", "", "everyone",
		"node: ", "tag:tag:muse",
	} {
		if empty.Allowed([]string{entry}) {
			t.Fatalf("empty caller matched malformed entry %q", entry)
		}
	}
	var nilCaller *Caller
	if nilCaller.Allowed([]string{"tag:muse"}) {
		t.Fatal("nil caller allowed")
	}
	if (&Caller{Loopback: true, Tags: []string{"tag:muse"}}).
		Allowed([]string{"tag:muse"}) {
		t.Fatal("loopback caller allowed via tag")
	}
	// Bare caller tags (no WhoIs "tag:" prefix) do not match.
	if (&Caller{Tags: []string{"muse"}}).Allowed([]string{"tag:muse"}) {
		t.Fatal("bare caller tag matched")
	}
	// Double-prefixed entries do not match a normal tag.
	if (&Caller{Tags: []string{"tag:muse"}}).
		Allowed([]string{"tag:tag:muse"}) {
		t.Fatal("double-prefixed entry matched")
	}
	caller := &Caller{
		NodeName:  "VM.ts.net.",
		UserLogin: "Owner@Example.com",
		Tags:      []string{"tag:Muse"},
	}
	for _, entry := range []string{
		"node:vm.ts.net", "node:vm.ts.net.", "user:owner@example.com",
		"tag:muse", "TAG:MUSE",
	} {
		if !caller.Allowed([]string{entry}) {
			t.Fatalf("caller did not match %q", entry)
		}
	}
	for _, entry := range []string{
		"node:other.ts.net", "user:other@example.com", "tag:other",
		"node:vm.ts.net:443", "user:owner@example.com:extra",
	} {
		if caller.Allowed([]string{entry}) {
			t.Fatalf("caller wrongly matched %q", entry)
		}
	}
}
