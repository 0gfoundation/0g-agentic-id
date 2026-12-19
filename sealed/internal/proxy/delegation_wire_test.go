package proxy

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

const delegationWireVectorsPath = "../../../docs/delegation-vectors.json"

func rawDelegationRequest(t *testing.T, k *delegationKeys, s *Server, header string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/log/agent", nil)
	msg := "0GSealLog:0x" + strings.Repeat("ab", 32) + ":" + itoa(time.Now().Unix()) + ":"
	r.Header.Set("X-Auth-Message", msg)
	r.Header.Set("X-Auth-Signature", holderSigner(k.holderKey)(msg))
	r.Header.Set(DelegationRecordHeader, header)
	r.Header.Set(DelegationSignatureHeader, "0x"+strings.Repeat("00", 65))
	w := httptest.NewRecorder()
	s.verifyOwnerSigAs(w, r, "0GSealLog", strings.Repeat("ab", 32), k.owner, "")
	return w
}

func wireVector(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(delegationWireVectorsPath)
	if err != nil {
		t.Fatalf("read delegation vectors: %v", err)
	}
	var file struct {
		MalformedRecords []map[string]any `json:"malformed_records"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse delegation vectors: %v", err)
	}
	for _, m := range file.MalformedRecords {
		if m["name"] == name {
			return m
		}
	}
	t.Fatalf("the vectors file has no %s entry", name)
	return nil
}

func paddedRecord(t *testing.T, k *delegationKeys, total int) string {
	t.Helper()
	trimmed := strings.TrimSpace(string(k.recordJSON()))
	if total < len(trimmed)+1 {
		t.Fatalf("padding %d below the record's %d bytes", total, len(trimmed))
	}
	pad := strings.Repeat(" ", total-len(trimmed))
	return strings.Replace(trimmed, "{", "{"+pad, 1)
}

func TestAPresentButEmptyRecordHeaderIsAMalformedRecord(t *testing.T) {
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	header, _ := wireVector(t, "record_header_empty")["header"].(string)
	r := httptest.NewRequest(http.MethodGet, "/log/agent", nil)
	msg := "0GSealLog:0x" + strings.Repeat("ab", 32) + ":" + itoa(time.Now().Unix()) + ":"
	r.Header.Set("X-Auth-Message", msg)
	r.Header.Set("X-Auth-Signature", holderSigner(k.holderKey)(msg))
	r.Header[DelegationRecordHeader] = []string{header}
	r.Header.Set(DelegationSignatureHeader, "0x"+strings.Repeat("00", 65))
	w := httptest.NewRecorder()
	s.verifyOwnerSigAs(w, r, "0GSealLog", strings.Repeat("ab", 32), k.owner, "")
	wantMalformedRecord(t, w)
}

func TestTheRecordHeaderIsCanonicalBase64Within8KiB(t *testing.T) {
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	wantMalformedRecord(t, rawDelegationRequest(t, k, s, wireVector(t, "record_base64_trailing_bits")["header"].(string)))
	over := wireVector(t, "record_over_8kib")
	pad, _ := over["pad_spaces"].(float64)
	padded := base64.StdEncoding.EncodeToString([]byte(string(k.recordJSON()) + strings.Repeat(" ", int(pad))))
	if len(padded) <= maxDelegationRecord {
		t.Fatalf("the padded record must pass the text limit and fail the decoded one, got %d", len(padded))
	}
	wantMalformedRecord(t, rawDelegationRequest(t, k, s, padded))
}

func TestARecordDecodedWithin8KiBIsNotRefusedForItsSize(t *testing.T) {
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	w := rawDelegationRequest(t, k, s, base64.StdEncoding.EncodeToString([]byte(paddedRecord(t, k, 8192))))
	if w.Code == http.StatusBadRequest && strings.Contains(w.Body.String(), "malformed_record") {
		t.Fatalf("8192 decoded bytes refused as malformed_record: %d %s", w.Code, w.Body)
	}
}
