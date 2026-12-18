package proxy

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func malformedDelegationRequest(t *testing.T, k *delegationKeys, s *Server, record []byte, sig string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/log/agent", nil)
	msg := "0GSealLog:0x" + strings.Repeat("ab", 32) + ":" + itoa(time.Now().Unix()) + ":"
	r.Header.Set("X-Auth-Message", msg)
	r.Header.Set("X-Auth-Signature", holderSigner(k.holderKey)(msg))
	r.Header.Set(DelegationRecordHeader, base64.StdEncoding.EncodeToString(record))
	r.Header.Set(DelegationSignatureHeader, sig)
	w := httptest.NewRecorder()
	s.verifyOwnerSigAs(w, r, "0GSealLog", strings.Repeat("ab", 32), k.owner, "")
	return w
}

func wantMalformedRecord(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); !strings.Contains(got, "application/json") {
		t.Fatalf("want a JSON refusal, got content-type %q", got)
	}
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("the refusal is not the attestor's JSON error: %v (%s)", err, w.Body.String())
	}
	if body.Error.Code != "malformed_record" || body.Error.Message == "" {
		t.Fatalf("want error.code malformed_record with a message, got %+v (%s)", body.Error, w.Body.String())
	}
}

func TestAnUnparsableRecordHeaderAnswersTheAttestorsMalformedRecordJSON(t *testing.T) {
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	m := k.recordJSON()
	upper0x := strings.Replace(string(m), `"id":"0x`, `"id":"0X`, 1)
	if upper0x == string(m) {
		upper0x = strings.Replace(string(m), `"id": "0x`, `"id": "0X`, 1)
	}
	wantMalformedRecord(t, malformedDelegationRequest(t, k, s, []byte(upper0x), "0x"+strings.Repeat("00", 65)))
	wantMalformedRecord(t, malformedDelegationRequest(t, k, s, []byte(`{}`), "0x"+strings.Repeat("00", 65)))
}

func TestAnUnparsableSignatureHeaderAnswersTheAttestorsMalformedRecordJSON(t *testing.T) {
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	wantMalformedRecord(t, malformedDelegationRequest(t, k, s, k.recordJSON(), "0xzz"))
	wantMalformedRecord(t, malformedDelegationRequest(t, k, s, k.recordJSON(), "0xAB"))
}

func TestTheSignatureHeaderIsExactly0xAnd130HexDigits(t *testing.T) {
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	sigs := map[string]string{
		"without 0x":     strings.Repeat("ab", 65),
		"64 bytes":       "0x" + strings.Repeat("ab", 64),
		"66 bytes":       "0x" + strings.Repeat("ab", 66),
		"upper-case 0X":  "0X" + strings.Repeat("ab", 65),
		"not hex":        "0x" + strings.Repeat("zz", 65),
		"empty":          "",
		"recovery id 37": "0x" + strings.Repeat("ab", 64) + "25",
	}
	for _, sig := range sigs {
		wantMalformedRecord(t, malformedDelegationRequest(t, k, s, k.recordJSON(), sig))
	}
}
