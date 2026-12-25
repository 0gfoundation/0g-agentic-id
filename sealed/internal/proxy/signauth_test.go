package proxy

import (
	"encoding/hex"
	"math/big"
	"net/http"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common/math"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
)

const reservedMessageRefusal = "this message form is reserved for request authentication"

func signRefusal(t *testing.T, code int, body string) {
	t.Helper()
	if code != http.StatusForbidden {
		t.Fatalf("status %d: %s", code, body)
	}
	if !strings.Contains(body, reservedMessageRefusal) {
		t.Fatalf("refusal does not name the reserved form: %s", body)
	}
}

func TestSignSocketRefusesRequestAuthenticationMessages(t *testing.T) {
	s, _ := signServer(t)
	for _, prefix := range []string{"0GSeal", "0GDeployments", "0GDelegation", "AgenticID.", "ProvisionBoot", "AgentDNA."} {
		for name, body := range map[string]map[string]string{
			"message":     {"message": prefix + "Auth:0xabc:1765851400"},
			"message_hex": {"message_hex": "0x" + hex.EncodeToString([]byte(prefix+" holder"))},
		} {
			rec := postSock(t, s, "/sign/personal_sign", body)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s %q: status %d, body %s", name, prefix, rec.Code, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), reservedMessageRefusal) {
				t.Fatalf("%s %q: %s", name, prefix, rec.Body)
			}
		}
	}
	for _, msg := range []string{"hello", "sign my note", "the ProvisionBoot era"} {
		rec := postSock(t, s, "/sign/personal_sign", map[string]string{"message": msg})
		if rec.Code != http.StatusOK {
			t.Fatalf("%q: status %d: %s", msg, rec.Code, rec.Body)
		}
	}
}

func TestSignSocketRefusesAgenticIDTypedData(t *testing.T) {
	s, _ := signServer(t)
	for _, name := range []string{"MyProtocol", "AgenticIDRegistry", "Delegate"} {
		rec := postSock(t, s, "/sign/typed_data", typedDataWithDomain(t, name))
		if rec.Code != http.StatusOK {
			t.Fatalf("domain %q: status %d: %s", name, rec.Code, rec.Body)
		}
	}
	rec := postSock(t, s, "/sign/typed_data", typedDataWithDomain(t, "AgenticID.Delegation"))
	signRefusal(t, rec.Code, rec.Body.String())
}

func TestSignSocketRecordsTheReservedMessageRefusal(t *testing.T) {
	s, _ := rulesServer(t)
	rec := postSock(t, s, "/sign/personal_sign", map[string]string{"message": "0GSealAuth:0xabc:1765851400"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	r := lastRecord(t, s)
	if r.Kind != "personal_sign" || r.Result != "refused" || !strings.Contains(r.Reason, "reserved for request authentication") {
		t.Fatalf("refusal record: %+v", r)
	}
}

func typedDataWithDomain(t *testing.T, name string) apitypes.TypedData {
	t.Helper()
	return apitypes.TypedData{
		Types: apitypes.Types{
			"EIP712Domain": {{Name: "name", Type: "string"}, {Name: "chainId", Type: "uint256"}},
			"Note":         {{Name: "text", Type: "string"}},
		},
		PrimaryType: "Note",
		Domain:      apitypes.TypedDataDomain{Name: name, ChainId: (*math.HexOrDecimal256)(big.NewInt(16602))},
		Message:     apitypes.TypedDataMessage{"text": "hi"},
	}
}

func TestSignSocketSignsNothingForTheStorageAccount(t *testing.T) {
	s, _ := signServer(t)
	for _, msg := range []string{"0G account key\naccount: a\nprincipal: p\nnonce: n", "0G account key"} {
		rec := postSock(t, s, "/sign/personal_sign", map[string]string{"message": msg})
		signRefusal(t, rec.Code, msg+": "+rec.Body.String())
	}
	rec := postSock(t, s, "/sign/typed_data", typedDataWithDomain(t, "0G Storage"))
	signRefusal(t, rec.Code, "0G Storage: "+rec.Body.String())
	if rec = postSock(t, s, "/sign/typed_data", typedDataWithDomain(t, "0G Storage Guide")); rec.Code != http.StatusOK {
		t.Fatalf("another domain: status %d: %s", rec.Code, rec.Body)
	}
	if rec = postSock(t, s, "/sign/personal_sign", map[string]string{"message": "My 0G account key fell into the sea"}); rec.Code != http.StatusOK {
		t.Fatalf("another message: status %d: %s", rec.Code, rec.Body)
	}
}

func TestSignSocketRefusesJSONEnvelopeMessages(t *testing.T) {
	s, _ := signServer(t)
	for name, msg := range map[string]string{
		"sandbox envelope": `{"action":"start","seal":"0x9cC5e35df899cF66Ad46772CCA6895C6D6588b15","ts":1765851400}`,
		"deploy envelope":  `{"action":"deploy","image":"example","ts":1765851400}`,
		"operator envelope": `{"action":"operator.v1","permissions":["start"],"ts":1765851400}`,
		"leading whitespace": "\n\t {\"action\":\"stop\",\"ts\":1765851400}",
	} {
		rec := postSock(t, s, "/sign/personal_sign", map[string]string{"message": msg})
		signRefusal(t, rec.Code, name+": "+rec.Body.String())
	}
	for _, msg := range []string{"start the sandbox please", `a {"action":"x"} inside`, "closing brace } only"} {
		rec := postSock(t, s, "/sign/personal_sign", map[string]string{"message": msg})
		if rec.Code != http.StatusOK {
			t.Fatalf("%q: status %d: %s", msg, rec.Code, rec.Body)
		}
	}
}

func TestSignSocketRefusesCredentialSetTypedData(t *testing.T) {
	s, _ := signServer(t)
	rec := postSock(t, s, "/sign/typed_data", typedDataWithDomain(t, "AgentDNA Credentials"))
	signRefusal(t, rec.Code, rec.Body.String())
	for _, name := range []string{"AgentDNA Credential", "Credentials", "AgentDNA Registry"} {
		rec := postSock(t, s, "/sign/typed_data", typedDataWithDomain(t, name))
		if rec.Code != http.StatusOK {
			t.Fatalf("domain %q: status %d: %s", name, rec.Code, rec.Body)
		}
	}
}

func TestSignSocketRecordsTheEnvelopeRefusal(t *testing.T) {
	s, _ := rulesServer(t)
	rec := postSock(t, s, "/sign/personal_sign", map[string]string{"message": `{"action":"start","ts":1765851400}`})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	r := lastRecord(t, s)
	if r.Kind != "personal_sign" || r.Result != "refused" || !strings.Contains(r.Reason, "reserved for request authentication") {
		t.Fatalf("refusal record: %+v", r)
	}
}
