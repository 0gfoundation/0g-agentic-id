package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/attestorhttp"
	"seal-verify/internal/dataplane"
)

func TestFilesMessage_IsTheTextTheAttestorReads(t *testing.T) {
	seal := "0x" + strings.Repeat("ab", 32)
	want := "AgentFiles.v1:" + seal + ":1a7674eb4ee78df7e1ac439a93c3fa8e3c945784d4dec9fd8e3011738b2f1d62"
	if got := filesMessage(seal, "tok"); got != want {
		t.Fatalf("%q", got)
	}
}

func frame(n byte, account, content string) string {
	head, _ := json.Marshal(map[string]any{"hash": "0x" + strings.Repeat(hex.EncodeToString([]byte{n}), 32), "account": account, "size": len(content), "chunk_size": 1 << 20})
	return string(head) + "\n" + content
}

func filesOf(t *testing.T, handler http.HandlerFunc) ([]string, error) {
	t.Helper()
	t.Setenv(attestorhttp.DevEnv, "true")
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	key := make([]byte, 32)
	key[31] = 7
	var got []string
	err := filesFrom(srv.URL+"/", "0x"+strings.Repeat("AB", 32), "tok", key)(context.Background(), func(f dataplane.FileAhead) {
		if f.Chunk != 1<<20 || f.Hash[0] != f.Hash[31] {
			t.Errorf("%+v", f)
		}
		got = append(got, hex.EncodeToString(f.Hash[:1])+" "+f.Account+" "+string(f.Body))
	})
	return got, err
}

func TestFilesFrom_AsksAsThisBootAndTakesEveryFile(t *testing.T) {
	got, err := filesOf(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var asked map[string]string
		if err := json.Unmarshal(raw, &asked); err != nil || len(asked) != 3 {
			t.Errorf("%s: %v", raw, err)
		}
		seal := "0x" + strings.Repeat("ab", 32)
		if r.Method != http.MethodPost || r.URL.Path != "/agent/files" || asked["seal_id"] != seal || asked["status_binding"] != "tok" {
			t.Errorf("%s %s %s", r.Method, r.URL.Path, raw)
		}
		sig, _ := hex.DecodeString(strings.TrimPrefix(asked["agent_seal_signature"], "0x"))
		sig[64] -= 27
		pub, err := crypto.SigToPub(crypto.Keccak256([]byte(filesMessage(seal, "tok"))), sig)
		key, _ := crypto.ToECDSA(append(make([]byte, 31), 7))
		if err != nil || crypto.PubkeyToAddress(*pub) != crypto.PubkeyToAddress(key.PublicKey) {
			t.Errorf("not signed by the agent: %v", err)
		}
		_, _ = io.WriteString(w, frame(1, "mine", "sealed\nbytes")+frame(2, "former", "")+frame(3, "mine", strings.Repeat("x", 3*fileHeadBytes)))
	})
	want := []string{"01 mine sealed\nbytes", "02 former ", "03 mine " + strings.Repeat("x", 3*fileHeadBytes)}
	if err != nil || strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("%d files, %v", len(got), err)
	}
}

func TestFilesFrom_SaysWhyThereIsNothing(t *testing.T) {
	got, err := filesOf(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no file of the agent was read ahead", http.StatusNotFound)
	})
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") || len(got) != 0 {
		t.Fatalf("%v, %v", got, err)
	}
}

func TestFilesFrom_GivesUpOnAnAttestorThatGoesQuiet(t *testing.T) {
	was := filesAheadQuiet
	filesAheadQuiet = 100 * time.Millisecond
	t.Cleanup(func() { filesAheadQuiet = was })
	for _, slow := range []int{0, 6} {
		began := time.Now()
		got, err := filesOf(t, func(w http.ResponseWriter, r *http.Request) {
			for i := range slow {
				_, _ = io.WriteString(w, frame(byte(i+1), "mine", "part"))
				w.(http.Flusher).Flush()
				time.Sleep(filesAheadQuiet / 3)
			}
			_, _ = io.ReadAll(r.Body)
			<-r.Context().Done()
		})
		if !errors.Is(err, errQuiet) || len(got) != slow {
			t.Fatalf("%d files, %v", len(got), err)
		}
		if took := time.Since(began); took > 3*time.Second {
			t.Fatalf("it took %v", took)
		}
	}
}

func TestReadFiles_StopsAtWhatIsNoFile(t *testing.T) {
	good := frame(1, "mine", "part")
	for what, tail := range map[string]string{
		"a name that ends early":  `{"hash":"0x01`,
		"a name that never ends":  strings.Repeat("x", 2*fileHeadBytes) + "\n",
		"a name that is not JSON": "<html>\n",
		"no hash":                 `{"size":1,"chunk_size":1}` + "\nx",
		"a short hash":            `{"hash":"0x01","size":1,"chunk_size":1}` + "\nx",
		"a size below 0":          `{"hash":"0x` + strings.Repeat("01", 32) + `","size":-1,"chunk_size":1}` + "\n",
		"more than it takes":      frame(2, "mine", strings.Repeat("x", 97)),
		"a file that breaks off":  strings.TrimSuffix(frame(2, "mine", "part"), "t"),
	} {
		var got []string
		err := readFiles(strings.NewReader(good+tail), 100, func(f dataplane.FileAhead) { got = append(got, string(f.Body)) })
		if err == nil || len(got) != 1 || got[0] != "part" {
			t.Fatalf("%s: %v, %v", what, got, err)
		}
	}
	err := readFiles(strings.NewReader(good+frame(2, "mine", strings.Repeat("x", 96))), 100, func(dataplane.FileAhead) {})
	if err != nil {
		t.Fatal(err)
	}
}
