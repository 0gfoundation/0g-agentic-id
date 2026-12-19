package proxy

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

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

const base64TrailingBitsVector = "eyJvd25lciI6IjB4QmQ4OTcxMDJhOEMyQUUwRDg4M0Y1MTY0OGVFYTVGMTdCYmVmODE5QSIsImhvbGRlciI6IjB4MEVGYTQ4MzlhZEZBZTM5RTM0ZjkzNjczMDI4ZWZCMzNBRjBCMENmNyIsImtpbmQiOiJzZXNzaW9uIiwiYWdlbnRzIjpbXSwicGVybWlzc2lvbnMiOlsic3RhdHVzIiwic2Vzc2lvbiIsImxvZ3MiLCJzZXR0aW5ncyIsImNyZWRlbnRpYWxzIiwibWVyZ2UiLCJzdGFydCIsInN0b3AiXSwiZXhwaXJlc19hdCI6MTc2NjM2OTgwMCwiaXNzdWVkX2F0IjoxNzY1ODUxNDAwLCJpZCI6IjB4MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEwMSJ9Ch=="

func paddedRecord(t *testing.T, k *delegationKeys, total int) string {
	t.Helper()
	trimmed := strings.TrimSpace(string(k.recordJSON()))
	if total < len(trimmed)+1 {
		t.Fatalf("padding %d below the record's %d bytes", total, len(trimmed))
	}
	pad := strings.Repeat(" ", total-len(trimmed))
	return strings.Replace(trimmed, "{", "{"+pad, 1)
}

func TestTheRecordHeaderIsCanonicalBase64Within8KiB(t *testing.T) {
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	wantMalformedRecord(t, rawDelegationRequest(t, k, s, base64TrailingBitsVector))
	wantMalformedRecord(t, rawDelegationRequest(t, k, s, base64.StdEncoding.EncodeToString([]byte(paddedRecord(t, k, 8193)))))
	over := base64.StdEncoding.EncodeToString([]byte(string(k.recordJSON()) + strings.Repeat(" ", 9000)))
	if len(over) <= maxDelegationRecord {
		t.Fatalf("the padded record must pass the text limit and fail the decoded one, got %d", len(over))
	}
	wantMalformedRecord(t, rawDelegationRequest(t, k, s, over))
}

func TestARecordDecodedWithin8KiBIsNotRefusedForItsSize(t *testing.T) {
	k := newDelegationKeys(t)
	s, _ := delegationServer(t, k.owner)
	w := rawDelegationRequest(t, k, s, base64.StdEncoding.EncodeToString([]byte(paddedRecord(t, k, 8192))))
	if w.Code == http.StatusBadRequest && strings.Contains(w.Body.String(), "malformed_record") {
		t.Fatalf("8192 decoded bytes refused as malformed_record: %d %s", w.Code, w.Body)
	}
}
