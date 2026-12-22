package proxy

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const signedObjectsVectorsPath = "../../../docs/delegation-vectors.json"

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

func TestSignRules_RefusesEverySignedObjectVector(t *testing.T) {
	raw, err := os.ReadFile(signedObjectsVectorsPath)
	if err != nil {
		t.Fatalf("read delegation vectors: %v", err)
	}
	var file struct {
		SignedObjects []struct {
			Name   string `json:"name"`
			Raw    string `json:"raw"`
			Expect string `json:"expect"`
		} `json:"signed_objects"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse delegation vectors: %v", err)
	}
	if len(file.SignedObjects) == 0 {
		t.Fatal("the vectors file carries no signed_objects")
	}
	for _, o := range file.SignedObjects {
		s, _ := rulesServer(t)
		if rec := postSock(t, s, "/sign/personal_sign", map[string]string{"message": o.Raw}); rec.Code != 403 {
			t.Errorf("%s: %d %s", o.Name, rec.Code, rec.Body)
		} else if r := lastRecord(t, s); r.Result != "refused" || r.Reason != reservedMessageReason {
			t.Errorf("%s: refusal record: %+v", o.Name, r)
		}
		if !strings.Contains(o.Expect, "malformed") {
			t.Errorf("%s: the vector pins %s", o.Name, o.Expect)
		}
	}
}
