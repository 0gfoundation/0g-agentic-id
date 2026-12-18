package delegation

import (
	"encoding/json"
	"testing"
)

func baseFields() map[string]any {
	return map[string]any{
		"owner":       "0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A",
		"holder":      "0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7",
		"kind":        "session",
		"agents":      []string{},
		"permissions": []string{"status"},
		"expires_at":  1766369800,
		"issued_at":   1765851400,
		"id":          "0x1111111111111111111111111111111111111111111111111111111111111101",
	}
}

func mustMarshal(t *testing.T, m map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const repeatedKeyRecord = `{"owner":"0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A","holder":"0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7","kind":"session","kind":"operator","agents":[],"permissions":[],"expires_at":1,"issued_at":1,"id":"0x1111111111111111111111111111111111111111111111111111111111111101"}`

const recasedKeysRecord = `{"Owner":"0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A","holder":"0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7","kind":"session","agents":[],"permissions":[],"expires_at":1,"issued_at":1,"id":"0x1111111111111111111111111111111111111111111111111111111111111101"}`

const zeroAddress = "0x0000000000000000000000000000000000000000"

func TestParseIsExactAboutTheKeysTheNullsAndThe0xPrefix(t *testing.T) {
	if _, err := Parse(mustMarshal(t, baseFields())); err != nil {
		t.Fatalf("the good record must still parse: %v", err)
	}

	bad := map[string][]byte{
		"a 0X id": func() []byte {
			m := baseFields()
			m["id"] = "0X" + "1111111111111111111111111111111111111111111111111111111111111101"
			return mustMarshal(t, m)
		}(),
		"a 0X owner": func() []byte {
			m := baseFields()
			m["owner"] = "0XBd897102a8C2AE0D883F51648eEa5F17Bbef819A"
			return mustMarshal(t, m)
		}(),
		"keys in any case": []byte(recasedKeysRecord),
		"a repeated key":   []byte(repeatedKeyRecord),
	}
	for _, field := range []string{"agents", "permissions", "kind"} {
		nulled := baseFields()
		nulled[field] = nil
		bad["null "+field] = mustMarshal(t, nulled)
		dropped := baseFields()
		delete(dropped, field)
		bad["missing "+field] = mustMarshal(t, dropped)
	}
	for name, raw := range bad {
		if _, err := Parse(raw); err == nil {
			t.Fatalf("%s: the attestor's parse_strict refuses this, so must the sealed parser; accepted %s", name, raw)
		}
	}
}

func TestParseLeavesTheZeroAddressToTheRules(t *testing.T) {
	for _, field := range []string{"owner", "holder"} {
		m := baseFields()
		m[field] = zeroAddress
		rec, err := Parse(mustMarshal(t, m))
		if err != nil {
			t.Fatalf("a zero %s is the rules' refusal, not the parser's: %v", field, err)
		}
		if field == "owner" && rec.Owner.Hex() != zeroAddress {
			t.Fatalf("the parsed owner is %s, want the zero address", rec.Owner.Hex())
		}
		if field == "holder" && rec.Holder.Hex() != zeroAddress {
			t.Fatalf("the parsed holder is %s, want the zero address", rec.Holder.Hex())
		}
	}
}
