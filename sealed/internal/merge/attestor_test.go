package merge

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/attestorhttp"
	"seal-verify/internal/dataplane"
)

func TestParseU256(t *testing.T) {
	for in, want := range map[string]int64{`"0x5"`: 5, `"0x0"`: 0, `"12"`: 12, `12`: 12, `"0xFF"`: 255} {
		n, err := parseU256(json.RawMessage(in))
		if err != nil || n.Int64() != want {
			t.Errorf("%s: %v, %v", in, n, err)
		}
	}
	for _, in := range []string{``, `null`, `"x"`, `"-1"`, `"0x` + strings.Repeat("f", 65) + `"`, `true`} {
		if _, err := parseU256(json.RawMessage(in)); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

// The attestor's MergeKeysResponse as serde writes it: a U256 as 0x hex,
// B256 and Bytes as 0x hex.
func TestParseKeysAnswer(t *testing.T) {
	raw := `{"source_agent_id":"0x5","entries":[{"data_description":"{\"role\":\"skills/\"}","data_hash":"` +
		hashHex(h32(3)) + `","sealed_key":"0x0102"}]}`
	a, err := parseKeysAnswer([]byte(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Source.Int64() != 5 || len(a.Entries) != 1 || a.Entries[0].DataHash != h32(3) ||
		hex.EncodeToString(a.Entries[0].SealedKey) != "0102" || a.Entries[0].Description != `{"role":"skills/"}` {
		t.Fatalf("%+v", a)
	}
	for _, bad := range []string{
		`{"entries":[]}`,
		`{"source_agent_id":"0x5","entries":[{"data_hash":"0x01","sealed_key":"0x01"}]}`,
		`{"source_agent_id":"0x5","entries":[{"data_hash":"` + hashHex(h32(3)) + `","sealed_key":"0102"}]}`,
		`{"source_agent_id":"0x5","entries":[{"data_hash":"` + hashHex(h32(3)) + `","sealed_key":"0x"}]}`,
	} {
		if _, err := parseKeysAnswer([]byte(bad), nil); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestParseKeysAnswer_TheReadKeysAreSealedToTheClone(t *testing.T) {
	key, _ := crypto.GenerateKey()
	read, _ := crypto.GenerateKey()
	priv := crypto.FromECDSA(key)
	seal := func(plain string) string {
		ct, err := dataplane.SealDataKey([]byte(plain), crypto.CompressPubkey(&key.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		return "0x" + hex.EncodeToString(ct)
	}
	answer := func(field string) []byte {
		return []byte(`{"source_agent_id":"0x5","entries":[]` + field + `}`)
	}
	one := `{"account":"acc","key":"0x` + hex.EncodeToString(crypto.FromECDSA(read)) + `"}`
	whole := func(keys string) string {
		return `{"version":1,"relayer":"https://relayer.example","chain_id":16602,"payouts":"0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b","read":[` + keys + `]}`
	}
	a, err := parseKeysAnswer(answer(`,"encrypted_read":"`+seal(whole(one))+`"`), priv)
	if err != nil || a.Storage == nil || a.Storage.Relayer != "https://relayer.example" || a.Storage.ChainID != 16602 ||
		len(a.Storage.Read) != 1 || a.Storage.Read[0].Account != "acc" || !a.Storage.Read[0].Key.Equal(read) {
		t.Fatalf("%+v, %v", a, err)
	}
	if a, err = parseKeysAnswer(answer(""), priv); err != nil || a.Storage != nil {
		t.Fatalf("%+v, %v", a, err)
	}
	other, _ := crypto.GenerateKey()
	for name, c := range map[string]struct {
		field string
		priv  []byte
	}{
		"another key": {seal(whole(one)), crypto.FromECDSA(other)},
		"not hex":     {"0xzz", priv},
		"a list only": {seal("[" + one + "]"), priv},
		"a bad key":   {seal(whole(`{"account":"acc","key":"0x12"}`)), priv},
	} {
		if _, err := parseKeysAnswer(answer(`,"encrypted_read":"`+c.field+`"`), c.priv); err == nil || !strings.Contains(err.Error(), "encrypted_read") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// POST /merge/keys carries the seal, the time and the agentSeal's raw
// keccak signature over "MergeKeys.v1:0x<seal>:<ts>" (the attestor's
// auth::merge); GET /config names the gate.
func TestHTTPAttestor(t *testing.T) {
	t.Setenv(attestorhttp.DevEnv, "true")
	key, _ := crypto.GenerateKey()
	seal := strings.Repeat("AB", 32)
	var got map[string]any
	gate := "0x00000000000000000000000000000000000000c1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/config":
			_, _ = w.Write([]byte(`{"clone_gate_addr":"` + gate + `","other":1}`))
		case "/merge/keys":
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &got)
			_, _ = w.Write([]byte(`{"source_agent_id":"0x7","entries":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	at := time.Unix(1_765_000_000, 0)
	a := HTTPAttestor{URL: srv.URL, SealID: seal, Priv: crypto.FromECDSA(key), Now: func() time.Time { return at }}

	g, err := a.CloneGate(context.Background())
	if err != nil || g != common.HexToAddress(gate) {
		t.Fatalf("gate %s, %v", g.Hex(), err)
	}
	ans, err := a.MergeKeys(context.Background(), 0)
	if err != nil || ans.Source.Int64() != 7 {
		t.Fatalf("keys %+v, %v", ans, err)
	}
	if got["seal_id"] != "0x"+strings.ToLower(seal) || got["timestamp"] != float64(at.Unix()) {
		t.Fatalf("request %v", got)
	}
	if _, has := got["block"]; has {
		t.Fatalf("a request for the current keys names a block: %v", got)
	}
	for _, token := range []string{"", "the boot's token"} {
		a.Token = func() string { return token }
		got = nil
		if _, err := a.MergeKeys(context.Background(), 0); err != nil {
			t.Fatal(err)
		}
		if named, has := got["status_binding"]; has != (token != "") || has && named != token {
			t.Fatalf("token %q: request %v", token, got)
		}
	}
	if _, err := a.MergeKeys(context.Background(), 77); err != nil || got["block"] != float64(77) {
		t.Fatalf("request at a block: %v, %v", got, err)
	}
	msg := "MergeKeys.v1:0x" + strings.ToLower(seal) + ":1765000000"
	if mergeKeysMessage(seal, at.Unix()) != msg {
		t.Fatalf("message %q", mergeKeysMessage(seal, at.Unix()))
	}
	sig, _ := hex.DecodeString(strings.TrimPrefix(got["agent_seal_signature"].(string), "0x"))
	sig[64] -= 27
	pub, err := crypto.SigToPub(crypto.Keccak256([]byte(msg)), sig)
	if err != nil || crypto.PubkeyToAddress(*pub) != crypto.PubkeyToAddress(key.PublicKey) {
		t.Fatalf("signature does not recover to the agentSeal (%v)", err)
	}
}

func TestHTTPAttestorRefusals(t *testing.T) {
	t.Setenv(attestorhttp.DevEnv, "true")
	cfg := `{"clone_gate_addr":null}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/config" {
			_, _ = w.Write([]byte(cfg))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"merge not allowed"}`))
	}))
	defer srv.Close()
	key, _ := crypto.GenerateKey()
	a := HTTPAttestor{URL: srv.URL, SealID: strings.Repeat("ab", 32), Priv: crypto.FromECDSA(key)}
	if _, err := a.CloneGate(context.Background()); err == nil || !strings.Contains(err.Error(), "names no CloneGate") {
		t.Fatalf("null gate: %v", err)
	}
	cfg = `{"clone_gate_addr":"0x0000000000000000000000000000000000000000"}`
	if _, err := a.CloneGate(context.Background()); err == nil {
		t.Fatal("zero gate accepted")
	}
	if _, err := a.MergeKeys(context.Background(), 0); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("403: %v", err)
	}
}
