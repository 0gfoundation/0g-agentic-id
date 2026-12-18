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

// The request-authentication message forms (0GSeal…, 0GDelegation…,
// AgenticID.…) are what the routes that trust agentSeal verify; agentSeal
// must never produce one itself.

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
	for _, prefix := range []string{"0GSeal", "0GDeployments", "0GDelegation", "AgenticID.", "ProvisionBoot"} {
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
	for _, msg := range []string{"hello", "sign my note", "ProvisionBooting now"} {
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
