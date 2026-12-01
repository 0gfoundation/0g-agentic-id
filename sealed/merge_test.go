package main

import "testing"

// Only the upstream record is left out of the boot restore; a legacy role
// still goes to HandleLegacy.
func TestIsUpstreamRecord(t *testing.T) {
	for desc, want := range map[string]bool{
		`{"role":"upstream","storage_ptr":{"root_hash":"0x01"},"upstream":{"source":"5","digest":"0x02"}}`: true,
		`{"role":"upstream"}`: true,
		`{"role":"persona"}`:  false,
		`{"role":"skills/"}`:  false,
		`upstream`:            false,
		`{"role":"Upstream"}`: false,
	} {
		if got := isUpstreamRecord(desc); got != want {
			t.Errorf("isUpstreamRecord(%s) = %v", desc, got)
		}
	}
}
