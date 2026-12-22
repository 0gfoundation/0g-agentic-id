package delegation

import (
	"encoding/hex"
	"testing"
)

func TestParseRefusesOddStrings(t *testing.T) {
	v := loadVectors(t)
	if _, err := Parse([]byte(`{"owner":"0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A","holder":"0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7","kind":"session","agents":[],"permissions":["status","session","logs","settings","credentials","merge","start","stop"],"expires_at":1766369800,"issued_at":1765851400,"id":"0x1111111111111111111111111111111111111111111111111111111111111101"}`)); err != nil {
		t.Fatalf("the plain record no longer parses: %v", err)
	}
	for _, name := range []string{"permission_null", "kind_lone_surrogate", "kind_invalid_utf8"} {
		payload, err := oddStringVector(v, name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(payload); err == nil {
			t.Errorf("%s: the parser accepted the record", name)
		}
	}
}

func oddStringVector(v *vectorsFile, name string) ([]byte, error) {
	for _, m := range v.MalformedRecords {
		if m.Name != name {
			continue
		}
		if m.Raw != "" {
			return []byte(m.Raw), nil
		}
		if m.RawHex != "" {
			return hex.DecodeString(m.RawHex)
		}
		return m.Record, nil
	}
	return nil, &missingVector{name}
}

type missingVector struct{ name string }

func (e *missingVector) Error() string { return "the vectors file has no " + e.name + " entry" }
