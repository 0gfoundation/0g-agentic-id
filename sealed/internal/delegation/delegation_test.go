package delegation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/eip712"
)

const vectorsPath = "../../../docs/delegation-vectors.json"
const tablePath = "../../../docs/delegation-permissions.json"

type caseVector struct {
	Name        string          `json:"name"`
	Record      json.RawMessage `json:"record"`
	Signature   string          `json:"signature"`
	Digest      string          `json:"digest"`
	Signer      string          `json:"signer"`
	AgentSealID string          `json:"agent_seal_id"`
	AgentSeal   string          `json:"agent_seal"`
	LiveOwner   string          `json:"live_owner"`
	Permission  string          `json:"permission"`
	Now         int64           `json:"now"`
	Revoked     []string        `json:"revoked"`
	Expect      string          `json:"expect"`
	OwnerSince  int64           `json:"owner_since"`
}

type vectorsFile struct {
	About  string `json:"about"`
	Domain struct {
		Name              string `json:"name"`
		Version           string `json:"version"`
		ChainID           uint64 `json:"chain_id"`
		VerifyingContract string `json:"verifying_contract"`
	} `json:"domain"`
	Keys struct {
		Owner     string `json:"owner"`
		Holder    string `json:"holder"`
		Other     string `json:"other"`
		AgentSeal string `json:"agent_seal"`
	} `json:"keys"`
	Agents struct {
		InScope    string `json:"in_scope"`
		OutOfScope string `json:"out_of_scope"`
	} `json:"agents"`
	SessionPreset            []string     `json:"session_preset"`
	SessionMaxDurationSecond int64        `json:"session_max_duration_seconds"`
	IssuedAtMaxFutureSecond  int64        `json:"issued_at_max_future_seconds"`
	Cases                    []caseVector `json:"cases"`
	MalformedRecords         []struct {
		Name      string          `json:"name"`
		Record    json.RawMessage `json:"record"`
		Raw       string          `json:"raw"`
		RawHex    string          `json:"raw_hex"`
		Header    string          `json:"header"`
		PadSpaces int             `json:"pad_spaces"`
		Expect    string          `json:"expect"`
	} `json:"malformed_records"`
	SignatureRefusals []struct {
		Name      string `json:"name"`
		Signature string `json:"signature"`
		Expect    string `json:"expect"`
	} `json:"signature_refusals"`
}

func loadVectors(t *testing.T) *vectorsFile {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("read delegation vectors: %v", err)
	}
	var v vectorsFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse delegation vectors: %v", err)
	}
	return &v
}

func TestConstantsMatchTheVectorsAndTheSharedTable(t *testing.T) {
	v := loadVectors(t)
	if v.Domain.Name != DomainName || v.Domain.Version != DomainVersion {
		t.Fatalf("vectors domain %s %s, module %s %s", v.Domain.Name, v.Domain.Version, DomainName, DomainVersion)
	}
	if v.SessionMaxDurationSecond != MaxSessionSeconds {
		t.Fatalf("vectors session max %d, module %d", v.SessionMaxDurationSecond, MaxSessionSeconds)
	}
	if v.IssuedAtMaxFutureSecond != MaxIssuedFutureSeconds {
		t.Fatalf("vectors issued-at skew %d, module %d", v.IssuedAtMaxFutureSecond, MaxIssuedFutureSeconds)
	}
	if strings.Join(v.SessionPreset, ",") != strings.Join(SessionPreset, ",") {
		t.Fatalf("vectors preset %v, module %v", v.SessionPreset, SessionPreset)
	}
	raw, err := os.ReadFile(tablePath)
	if err != nil {
		t.Fatalf("read shared table: %v", err)
	}
	var table struct {
		Permissions []string          `json:"permissions"`
		SealedTags  map[string]string `json:"sealed_tags"`
		Delegations struct {
			Domain                    string   `json:"domain"`
			Version                   string   `json:"version"`
			Kinds                     []string `json:"kinds"`
			SessionPreset             []string `json:"session_preset"`
			SessionMaxDurationSeconds int64    `json:"session_max_duration_seconds"`
			IssuedAtMaxFutureSeconds  int64    `json:"issued_at_max_future_seconds"`
			Refusals                  []string `json:"refusals"`
			OperatorAllowed           []string `json:"operator_allowed"`
		} `json:"delegations"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatalf("parse shared table: %v", err)
	}
	if table.Delegations.Domain != DomainName || table.Delegations.Version != DomainVersion {
		t.Fatalf("table delegations domain %s %s", table.Delegations.Domain, table.Delegations.Version)
	}
	if strings.Join(table.Delegations.SessionPreset, ",") != strings.Join(SessionPreset, ",") {
		t.Fatalf("table preset %v, module %v", table.Delegations.SessionPreset, SessionPreset)
	}
	if table.Delegations.SessionMaxDurationSeconds != MaxSessionSeconds {
		t.Fatalf("table session max %d", table.Delegations.SessionMaxDurationSeconds)
	}
	if table.Delegations.IssuedAtMaxFutureSeconds != MaxIssuedFutureSeconds {
		t.Fatalf("table issued-at skew %d", table.Delegations.IssuedAtMaxFutureSeconds)
	}
	if strings.Join(table.Delegations.Kinds, ",") != "session,operator" {
		t.Fatalf("table kinds %v", table.Delegations.Kinds)
	}
	if strings.Join(table.Permissions, ",") != strings.Join(Permissions, ",") {
		t.Fatalf("table permissions %v, module %v", table.Permissions, Permissions)
	}
	if strings.Join(table.Delegations.OperatorAllowed, ",") != strings.Join(OperatorAllowed, ",") {
		t.Fatalf("table operator_allowed %v, module %v", table.Delegations.OperatorAllowed, OperatorAllowed)
	}
	for _, set := range [][]string{OperatorAllowed, SessionPreset} {
		for _, p := range set {
			if !lists(Permissions, p) {
				t.Fatalf("permission %q is not in the table's permissions", p)
			}
		}
	}
	if lists(OperatorAllowed, "credentials") {
		t.Fatal("an operator record never carries credentials")
	}
	if !reflect.DeepEqual(table.SealedTags, SealedTags) {
		t.Fatalf("sealed tags: table %v, module %v", table.SealedTags, SealedTags)
	}
	for tag, p := range SealedTags {
		if !lists(Permissions, p) {
			t.Errorf("tag %s asks %q, which the table does not list", tag, p)
		}
		if got, ok := TagPermission(tag); !ok || got != p {
			t.Errorf("tag %s does not answer its own permission", tag)
		}
	}
	if _, ok := TagPermission("0GSealNope"); ok {
		t.Error("a tag outside the table answers a permission")
	}
	var signatures struct {
		SealedSignatures map[string]string `json:"sealed_signatures"`
	}
	if err := json.Unmarshal(raw, &signatures); err != nil {
		t.Fatalf("parse shared table signatures: %v", err)
	}
	if !reflect.DeepEqual(signatures.SealedSignatures, SealedSignatures) {
		t.Fatalf("sealed signatures: table %v, module %v", signatures.SealedSignatures, SealedSignatures)
	}
	if SealedSignatures["CredentialSet"] != "owner" {
		t.Fatalf("the table lets %s sign a credential set, only the owner's own wallet may", SealedSignatures["CredentialSet"])
	}
	if !lists(Permissions, SealedSignatures["Approval"]) {
		t.Fatalf("the table lets the holder of %q sign an approval, which is not a permission", SealedSignatures["Approval"])
	}
	all := []Verdict{
		VerdictMalformedRecord, VerdictNotOwnerSigned, VerdictHolderIsAgentSeal, VerdictUnknownKind,
		VerdictEmptyAgentsOperator, VerdictAgentOutOfScope, VerdictUnknownPermission,
		VerdictOutsideSessionPreset, VerdictOutsideOperatorSet, VerdictSessionExpiresBeyondSevenDays,
		VerdictIssuedInFuture, VerdictOwnerNotLiveOwner, VerdictIssuedBeforeOwner, VerdictSignerNotHolder,
		VerdictExpired, VerdictRevoked, VerdictMissingPermission, VerdictSessionRecordRequired,
	}
	if len(all) != len(table.Delegations.Refusals) {
		t.Fatalf("table refusals %v", table.Delegations.Refusals)
	}
	for i, v := range all {
		if v.String() != table.Delegations.Refusals[i] {
			t.Fatalf("refusal %d: module %s, table %s", i, v.String(), table.Delegations.Refusals[i])
		}
	}
}

func TestEveryVectorCaseAnswersWithThePinnedVerdict(t *testing.T) {
	v := loadVectors(t)
	contract, err := eip712.Address(v.Domain.VerifyingContract)
	if err != nil {
		t.Fatalf("contract: %v", err)
	}
	d := Domain{ChainID: v.Domain.ChainID, Contract: contract}
	if len(v.Cases) != 31 {
		t.Fatalf("the vectors file holds %d cases, the shared check is pinned by 31", len(v.Cases))
	}
	for _, c := range v.Cases {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			r, err := Parse(c.Record)
			if err != nil {
				t.Fatalf("parse record: %v", err)
			}
			digest, err := r.Digest(d)
			if err != nil {
				t.Fatalf("digest: %v", err)
			}
			if digest.Hex() != strings.ToLower(c.Digest) {
				t.Errorf("digest %s, pinned %s", digest.Hex(), c.Digest)
			}
			sig, err := eip712.DecodeSignature(c.Signature)
			if err != nil {
				t.Fatalf("signature: %v", err)
			}
			signer, err := eip712.Address(c.Signer)
			if err != nil {
				t.Fatalf("signer: %v", err)
			}
			agentSeal, err := eip712.Address(c.AgentSeal)
			if err != nil {
				t.Fatalf("agent seal: %v", err)
			}
			liveOwner, err := eip712.Address(c.LiveOwner)
			if err != nil {
				t.Fatalf("live owner: %v", err)
			}
			revoked := map[string]bool{}
			for _, id := range c.Revoked {
				revoked[strings.ToLower(id)] = true
			}
			verdict := Check(r, sig, d, signer, c.AgentSealID, agentSeal, liveOwner, c.OwnerSince, c.Permission,
				time.Unix(c.Now, 0).UTC(), func(id string) bool { return revoked[strings.ToLower(id)] })
			if verdict.String() != c.Expect {
				t.Errorf("verdict %s, expect %s", verdict.String(), c.Expect)
			}
		})
	}
}

func TestAgentsScopeVectorNamesRefuseAnAgentOutsideTheRecord(t *testing.T) {
	v := loadVectors(t)
	var allow *caseVector
	for i := range v.Cases {
		if v.Cases[i].Name == "allow_operator_no_expiry" {
			c := v.Cases[i]
			allow = &c
			break
		}
	}
	if allow == nil {
		t.Fatalf("the vectors file has no allow_operator_no_expiry case to anchor the scope ids")
	}
	r, err := Parse(bytes.TrimSpace(allow.Record))
	if err != nil {
		t.Fatalf("parse %s: %v", allow.Name, err)
	}
	agentSeal, err := eip712.Address(allow.AgentSeal)
	if err != nil {
		t.Fatalf("%s: agent seal: %v", allow.Name, err)
	}
	liveOwner, err := eip712.Address(allow.LiveOwner)
	if err != nil {
		t.Fatalf("%s: live owner: %v", allow.Name, err)
	}
	inScope := CheckRules(r, common.Address{}, v.Agents.InScope, agentSeal, liveOwner, allow.OwnerSince, allow.Permission,
		time.Unix(allow.Now, 0).UTC(), nil)
	outOfScope := CheckRules(r, common.Address{}, v.Agents.OutOfScope, agentSeal, liveOwner, allow.OwnerSince, allow.Permission,
		time.Unix(allow.Now, 0).UTC(), nil)
	if inScope == VerdictAgentOutOfScope {
		t.Fatalf("the in_scope agent id must fall inside the record's agents")
	}
	if outOfScope != VerdictAgentOutOfScope {
		t.Fatalf("the out_of_scope agent id must refuse, got %s", outOfScope)
	}
}

func TestParseRefusesMalformedRecords(t *testing.T) {
	v := loadVectors(t)
	good := v.Cases[0].Record
	if r, err := Parse(bytes.TrimSpace(good)); err != nil || r == nil {
		t.Fatalf("parse good record: %v", err)
	}
	for _, m := range v.MalformedRecords {
		if m.Header != "" {
			continue
		}
		payload := m.Record
		if m.Raw != "" {
			payload = []byte(m.Raw)
		}
		if m.RawHex != "" {
			b, err := hex.DecodeString(m.RawHex)
			if err != nil {
				t.Fatalf("%s: raw_hex: %v", m.Name, err)
			}
			payload = b
		}
		if m.PadSpaces > 0 {
			payload = append(append([]byte{}, payload...), []byte(strings.Repeat(" ", m.PadSpaces))...)
		}
		if _, err := Parse(payload); err == nil {
			t.Fatalf("%s: parse accepted %s", m.Name, payload)
		}
	}
	for _, raw := range [][]byte{
		[]byte(`{"owner": "0x0000000000000000000000000000000000000001"}`),
	} {
		if _, err := Parse(raw); err == nil {
			t.Fatalf("parse accepted %s", raw)
		}
	}
}

func agentsListed(n int) []string {
	agents := make([]string, n)
	for i := range agents {
		agents[i] = fmt.Sprintf("0x%s%02x", strings.Repeat("ab", 31), i+1)
	}
	return agents
}

func recordListingAgents(agents []string) []byte {
	raw, err := json.Marshal(map[string]any{
		"owner":       "0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A",
		"holder":      "0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7",
		"kind":        KindOperator,
		"agents":      agents,
		"permissions": []string{"status"},
		"expires_at":  0,
		"issued_at":   1765851400,
		"id":          "0x1111111111111111111111111111111111111111111111111111111111111101",
	})
	if err != nil {
		panic(err)
	}
	return raw
}

func TestParseRefusesARecordThatListsTooManyAgentsOrOneAgentTwice(t *testing.T) {
	if r, err := Parse(recordListingAgents(agentsListed(64))); err != nil || len(r.Agents) != 64 {
		t.Fatalf("a record listing 64 distinct agents parses: %v", err)
	}
	lower := "0x" + strings.Repeat("aa", 32)
	upper := "0x" + strings.ToUpper(strings.Repeat("aa", 32))
	for _, c := range []struct {
		name   string
		agents []string
	}{
		{"65 distinct agents", agentsListed(65)},
		{"one agent listed twice", []string{lower, lower}},
		{"one agent listed twice in two spellings", []string{lower, upper}},
	} {
		if _, err := Parse(recordListingAgents(c.agents)); err == nil {
			t.Errorf("%s: the parser accepted the record", c.name)
		}
	}
}

func recordWithRepeat(first string, firstRaw string, secondRaw string) []byte {
	return []byte(fmt.Sprintf(
		`{"owner":"0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A","holder":"0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7","kind":"session","%s":%s,"%s":%s,%s`,
		first, firstRaw, first, secondRaw,
		`"permissions":["status"],"expires_at":1766369800,"issued_at":1765851400,"id":"0x1111111111111111111111111111111111111111111111111111111111111101"}`,
	))
}

func TestParseRefusesRepeatedKeysAfterEveryValueType(t *testing.T) {
	for _, c := range []struct {
		name      string
		first     string
		firstRaw  string
		secondRaw string
	}{
		{"array value", "agents", `[]`, `[]`},
		{"object value", "kind", `{"nested":true}`, `"session"`},
		{"number value", "expires_at", `1766369800`, `1766369800`},
		{"boolean value", "kind", `true`, `"session"`},
		{"null value", "agents", `null`, `[]`},
		{"string value", "kind", `"session"`, `"operator"`},
	} {
		if _, err := Parse(recordWithRepeat(c.first, c.firstRaw, c.secondRaw)); err == nil || !strings.Contains(err.Error(), "repeated") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	v := loadVectors(t)
	repeated := false
	for _, m := range v.MalformedRecords {
		if m.Name == "agents_key_repeated" {
			repeated = true
			if _, err := Parse([]byte(m.Raw)); err == nil || !strings.Contains(err.Error(), "repeated") {
				t.Errorf("agents_key_repeated: %v", err)
			}
		}
	}
	if !repeated {
		t.Fatal("the vectors file has no agents_key_repeated entry")
	}
}

func TestParseRefusesNumbersThatAreNotPlainDecimalIntegers(t *testing.T) {
	if _, err := Parse(recordsWithNumbers("1766369800", "1765851400")); err != nil {
		t.Fatalf("plain integers parse: %v", err)
	}
	for _, c := range []struct {
		name    string
		expires string
		issued  string
	}{
		{"expires_at with a fraction", "1766369800.0", "1765851400"},
		{"expires_at with an exponent", "1.7663698e9", "1765851400"},
		{"expires_at negative zero", "-0", "1765851400"},
		{"issued_at negative zero", "1766369800", "-0"},
		{"expires_at plus zero", "+1766369800", "1765851400"},
		{"expires_at hex", "0x10", "1765851400"},
	} {
		raw := recordsWithNumbers(c.expires, c.issued)
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: the parser accepted %s", c.name, raw)
		}
	}
}

func recordsWithNumbers(expiresAt string, issuedAt string) []byte {
	return []byte(fmt.Sprintf(
		`{"owner":"0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A","holder":"0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7","kind":"session","agents":[],"permissions":["status"],"expires_at":%s,"issued_at":%s,"id":"0x1111111111111111111111111111111111111111111111111111111111111101"}`,
		expiresAt, issuedAt,
	))
}

func TestTheCheckIsSplitIntoSignatureAndRules(t *testing.T) {
	v := loadVectors(t)
	contract, err := eip712.Address(v.Domain.VerifyingContract)
	if err != nil {
		t.Fatalf("contract: %v", err)
	}
	d := Domain{ChainID: v.Domain.ChainID, Contract: contract}
	allow := caseByName(t, v, "allow_session_all_agents")
	wrong := caseByName(t, v, "wrong_signer_not_owner_signed")
	rAllow, err := Parse(allow.Record)
	if err != nil {
		t.Fatal(err)
	}
	rWrong, err := Parse(wrong.Record)
	if err != nil {
		t.Fatal(err)
	}
	sigAllow, err := eip712.DecodeSignature(allow.Signature)
	if err != nil {
		t.Fatal(err)
	}
	sigWrong, err := eip712.DecodeSignature(wrong.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if got := VerifySignature(rAllow, sigAllow, d); got != VerdictAllow {
		t.Fatalf("verify allow: %s", got)
	}
	if got := VerifySignature(rWrong, sigWrong, d); got != VerdictNotOwnerSigned {
		t.Fatalf("verify wrong: %s", got)
	}
	rulesAllow, err := eip712.Address(allow.Signer)
	if err != nil {
		t.Fatal(err)
	}
	agentSeal, err := eip712.Address(allow.AgentSeal)
	if err != nil {
		t.Fatal(err)
	}
	liveOwner, err := eip712.Address(allow.LiveOwner)
	if err != nil {
		t.Fatal(err)
	}
	if got := CheckRules(rAllow, rulesAllow, allow.AgentSealID, agentSeal, liveOwner, allow.OwnerSince, allow.Permission,
		time.Unix(allow.Now, 0).UTC(), nil); got != VerdictAllow {
		t.Fatalf("rules allow: %s", got)
	}
}

func TestSignatureRefusals(t *testing.T) {
	v := loadVectors(t)
	contract, err := eip712.Address(v.Domain.VerifyingContract)
	if err != nil {
		t.Fatalf("contract: %v", err)
	}
	d := Domain{ChainID: v.Domain.ChainID, Contract: contract}
	allow := caseByName(t, v, "allow_session_all_agents")
	r, err := Parse(allow.Record)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range v.SignatureRefusals {
		seen[c.Name] = true
		sig, err := eip712.DecodeSignature(c.Signature)
		switch c.Expect {
		case "malformed_record":
			if err == nil {
				t.Errorf("%s: the recovery byte must be outside the wallet forms", c.Name)
			}
		case "not_owner_signed":
			if err != nil {
				t.Fatalf("%s: decode signature: %v", c.Name, err)
			}
			if got := VerifySignature(r, sig, d); got != VerdictNotOwnerSigned {
				t.Errorf("%s: got %s, want not_owner_signed", c.Name, got)
			}
		default:
			t.Fatalf("%s: unknown pinned expect %q", c.Name, c.Expect)
		}
	}
	if !seen["signature_recovery_byte_37"] || !seen["signature_high_s"] {
		t.Fatal("the vectors file has no signature_recovery_byte_37 or signature_high_s entry")
	}
	foundArray := false
	for _, m := range v.MalformedRecords {
		if m.Name == "record_as_array" && m.Raw != "" {
			foundArray = true
			if _, err := Parse([]byte(m.Raw)); err == nil {
				t.Fatalf("record_as_array: parse accepted %s", m.Raw)
			}
		}
	}
	if !foundArray {
		t.Fatal("the vectors file has no record_as_array entry")
	}
}

func rulesRecord(kind string, permissions ...string) *Record {
	return &Record{
		Owner:       common.HexToAddress("0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A"),
		Holder:      common.HexToAddress("0x0EFa4839adFAe39E34f93673028efB33AF0B0Cf7"),
		Kind:        kind,
		Agents:      []common.Hash{common.HexToHash("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1")},
		Permissions: permissions,
		ExpiresAt:   0,
		IssuedAt:    1765851400,
		ID:          common.HexToHash("0x2222222222222222222222222222222222222222222222222222222222222201"),
	}
}

func TestIssuedBeforeOwnerRefusesARecordOlderThanTheLiveOwner(t *testing.T) {
	issued := int64(1765851400)
	now := time.Unix(1765855000, 0).UTC()
	seal := "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1"
	r := rulesRecord(KindOperator, "start")
	for _, c := range []struct {
		name       string
		ownerSince int64
		want       Verdict
	}{
		{"never transferred", 0, VerdictAllow},
		{"owner got the agent one second after the record", issued + 1, VerdictIssuedBeforeOwner},
		{"owner got the agent when the record was issued", issued, VerdictAllow},
		{"owner got the agent long before the record", issued - 1000, VerdictAllow},
		{"owner dated before the epoch", -1, VerdictAllow},
		{"owner dated at the end of time", math.MaxInt64, VerdictIssuedBeforeOwner},
	} {
		if got := CheckRules(r, r.Holder, seal, common.Address{}, r.Owner, c.ownerSince, "start", now, nil); got != c.want {
			t.Errorf("%s: owner_since %d: verdict %s, want %s", c.name, c.ownerSince, got, c.want)
		}
	}
}

func TestIssuedBeforeOwnerSitsBetweenTheLiveOwnerAndTheSigner(t *testing.T) {
	now := time.Unix(1765855000, 0).UTC()
	seal := "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1"
	ownerSince := int64(1765851500)
	r := rulesRecord(KindOperator, "start")
	other := common.HexToAddress("0xBf6a3a0eEe84533938301A056A8d5Ca23E715Dec")
	if got := CheckRules(r, other, seal, common.Address{}, r.Owner, ownerSince, "start", now, nil); got != VerdictIssuedBeforeOwner {
		t.Errorf("wrong signer and an old record: verdict %s, want issued_before_owner", got)
	}
	if got := CheckRules(r, r.Holder, seal, common.Address{}, other, ownerSince, "start", now, nil); got != VerdictOwnerNotLiveOwner {
		t.Errorf("another live owner and an old record: verdict %s, want owner_not_live_owner", got)
	}
	expired := rulesRecord(KindOperator, "start")
	expired.ExpiresAt = 1765851400
	if got := CheckRules(expired, r.Holder, seal, common.Address{}, r.Owner, ownerSince, "start", now, nil); got != VerdictIssuedBeforeOwner {
		t.Errorf("expired and old: verdict %s, want issued_before_owner", got)
	}
	if got := CheckRules(expired, r.Holder, seal, common.Address{}, r.Owner, 0, "start", now, nil); got != VerdictExpired {
		t.Errorf("expired only: verdict %s, want expired", got)
	}
	revokedID := func(id string) bool { return true }
	if got := CheckRules(r, r.Holder, seal, common.Address{}, r.Owner, ownerSince, "start", now, revokedID); got != VerdictIssuedBeforeOwner {
		t.Errorf("revoked and old: verdict %s, want issued_before_owner", got)
	}
	future := rulesRecord(KindOperator, "start")
	future.IssuedAt = 1797391000
	if got := CheckRules(future, r.Holder, seal, common.Address{}, r.Owner, math.MaxInt64, "start", now, nil); got != VerdictIssuedInFuture {
		t.Errorf("future and older than any owner: verdict %s, want issued_in_future", got)
	}
}

func TestOperatorSetRuleReadsTheTableAndKeepsItsPlace(t *testing.T) {
	now := time.Unix(1765855000, 0).UTC()
	seal := "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1"
	agentSeal := common.Address{}
	check := func(r *Record, permission string) Verdict {
		return CheckRules(r, r.Holder, seal, agentSeal, r.Owner, 0, permission, now, nil)
	}
	for _, p := range Permissions {
		want := VerdictAllow
		if !lists(OperatorAllowed, p) {
			want = VerdictOutsideOperatorSet
		}
		if got := check(rulesRecord(KindOperator, p), p); got != want {
			t.Errorf("operator record listing %s: verdict %s, want %s", p, got, want)
		}
	}
	if got := check(rulesRecord(KindSession, "recreate"), "recreate"); got != VerdictUnknownPermission {
		t.Errorf("session record listing recreate: verdict %s, want unknown_permission", got)
	}
	if got := check(rulesRecord(KindOperator, "start"), "credentials"); got != VerdictMissingPermission {
		t.Errorf("operator record without credentials asked for credentials: verdict %s, want missing_permission", got)
	}
	if got := check(rulesRecord(KindOperator, "start", "bogus"), "start"); got != VerdictUnknownPermission {
		t.Errorf("operator record listing an unknown name: verdict %s, want unknown_permission", got)
	}
	if got := check(rulesRecord(KindOperator, "credentials", "start"), "start"); got != VerdictOutsideOperatorSet {
		t.Errorf("operator record listing credentials: verdict %s, want outside_operator_set", got)
	}
	rec := rulesRecord(KindOperator, "credentials")
	outOfScope := CheckRules(rec, rec.Holder, loadVectors(t).Agents.OutOfScope, agentSeal, rec.Owner, 0, "status", now, nil)
	if outOfScope != VerdictAgentOutOfScope {
		t.Errorf("out-of-scope agent and credentials listed: verdict %s, want agent_out_of_scope", outOfScope)
	}
}

func caseByName(t *testing.T, v *vectorsFile, name string) caseVector {
	t.Helper()
	for _, c := range v.Cases {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no vector case named %s", name)
	return caseVector{}
}
