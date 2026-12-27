package proxy

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"seal-verify/internal/delegation"
	"seal-verify/internal/logger"
)

var hexAddressOrID = regexp.MustCompile(`(?i)0x[0-9a-f]{40}`)

func TestRecordRequestsLogOnceAnHourNamingNoHolderOrRecord(t *testing.T) {
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	k.recordID = "0x" + strings.Repeat("10", 32)
	s, sealID := delegationServer(t, k.owner)
	for i := 0; i < 1000; i++ {
		r := k.delegationRequest("0GSealLog", sealID, holderSigner(k.holderKey))
		r.Header.Set(DelegationSignatureHeader, k.ownerSignature(s.delegationDomain()))
		w := httptest.NewRecorder()
		if _, ok := s.verifyOwnerSigAs(w, r, "0GSealLog", sealID, k.owner, ""); !ok {
			t.Fatalf("record request %d: HTTP %d: %s", i, w.Code, w.Body.String())
		}
	}
	var served []string
	for _, line := range logger.Lines() {
		if strings.Contains(line, "0GSealLog") && strings.Contains(line, "delegation") {
			served = append(served, line)
		}
	}
	if len(served) != 1 {
		t.Fatalf("a thousand requests under one record added %d lines to the public log, want one:\n%s", len(served), strings.Join(served, "\n"))
	}
	if !strings.Contains(served[0], "session") {
		t.Fatalf("the line must name the record's kind: %q", served[0])
	}
	lowered := strings.ToLower(served[0])
	if strings.Contains(lowered, strings.ToLower(k.holder)) || strings.Contains(lowered, strings.ToLower(k.recordID)) || hexAddressOrID.MatchString(served[0]) {
		t.Fatalf("the public log names a holder or a record: %q", served[0])
	}
}
