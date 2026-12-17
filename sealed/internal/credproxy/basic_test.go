package credproxy

import "testing"

func TestBasicForPrefersTheGroup(t *testing.T) {
	reg := NewRegistry()
	basic := []Position{{Kind: PosBasic, Username: "x-access-token"}}
	if err := reg.Replace([]*Entry{
		{Name: "a-op", Group: "0xop", Hosts: []string{"github.com"}, Positions: basic, Value: []byte("op-token-value")},
		{Name: "b-op", Group: "0xop", Hosts: []string{"github.com"}, Positions: basic, Value: []byte("op-token-other")},
		{Name: "z-owner", Group: "0xowner", Hosts: []string{"github.com"}, Positions: basic, Value: []byte("owner-token-value")},
	}); err != nil {
		t.Fatal(err)
	}
	if _, name, ok := reg.BasicFor("github.com", "0xowner"); !ok || name != "z-owner" {
		t.Fatalf("preferred group: %q %v", name, ok)
	}
	if _, name, ok := reg.BasicFor("github.com", "0xnobody"); !ok || name != "a-op" {
		t.Fatalf("no preferred entry: %q %v", name, ok)
	}
	if _, _, ok := reg.BasicFor("gitlab.com", "0xowner"); ok {
		t.Fatal("an entry for another host answered")
	}
}
