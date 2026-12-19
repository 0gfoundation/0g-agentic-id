package proxy

import (
	"strings"
	"testing"
)

func TestSignRules_RefusesJSONTopLevelContainers(t *testing.T) {
	cases := map[string]string{
		"an array":                  `["stop",null,null,1234567890123,"n1",null,null,"0x0000000000000000000000000000000000000009"]`,
		"an array with whitespace":  " \t\r\n" + `["stop"]`,
		"an object":                 `{"kind":"stop"}`,
		"an object with whitespace": "\n {\"kind\":\"stop\"}",
	}
	for name, msg := range cases {
		s, _ := rulesServer(t)
		if rec := postSock(t, s, "/sign/personal_sign", map[string]string{"message": msg}); rec.Code != 403 {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
		r := lastRecord(t, s)
		if r.Result != "refused" || r.Reason != reservedMessageReason {
			t.Fatalf("%s: refusal record: %+v", name, r)
		}
	}
	s, _ := rulesServer(t)
	if rec := postSock(t, s, "/sign/personal_sign", map[string]string{"message": "an ordinary message"}); rec.Code != 200 {
		t.Fatalf("plain text: %d %s", rec.Code, rec.Body)
	}
	if r := lastRecord(t, s); r.Result != "signed" || !strings.Contains(r.Text, "ordinary") {
		t.Fatalf("plain text record: %+v", r)
	}
	if rec := postSock(t, s, "/sign/personal_sign", map[string]string{"message_hex": `5b2273746f70225d`}); rec.Code != 403 {
		t.Fatalf("hex array: %d %s", rec.Code, rec.Body)
	}
}
