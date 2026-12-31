package dataplane

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-storage-v2-sdk/0g-storage-common/relaywire"
	"github.com/ethereum/go-ethereum/common"
)

func names(v V2, files ...common.Hash) V2 {
	for _, h := range files {
		v.Files = append(v.Files, NamedFile{Hash: h, Size: 1})
	}
	return v
}

func eventually(t *testing.T, what string, is func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !is(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within 10s: %s", what)
		}
	}
}

func downloads(t *testing.T, h common.Hash, want []byte) {
	t.Helper()
	got, err := Download(context.Background(), h.Hex(), Location{V2: true})
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("Download = %d bytes, %v", len(got), err)
	}
}

func TestParseStorage_TakesTheFilesItIsTold(t *testing.T) {
	a, b := strings.Repeat("0a", 32), strings.Repeat("0b", 32)
	for told, want := range map[string]int{
		`,"files":[{"hash":"0x` + a + `","size":7,"account":"a"},{"hash":"0x` + b + `","size":0}]`: 2,
		`,"files":[{"hash":"0x` + a + `","size":-7},{"hash":"not one","size":3}]`:                  0,
		`,"files":{"0x` + a + `":7}`: 0,
		``:                           0,
	} {
		v, err := ParseStorage([]byte(`{"version":1,"relayer":"https://r.example","chain_id":16602,"payouts":"` + testPayouts.Hex() + `","write":{"account":"a","key":"0x` + strings.Repeat("11", 32) + `"}` + told + `}`))
		if err != nil || len(v.Files) != want {
			t.Fatalf("%s: %+v, %v", told, v, err)
		}
		if want > 0 && (v.Files[0].Size != 7 || v.Files[0].Hash != common.HexToHash(a) || v.Files[0].Account != "a" || v.Files[1].Account != "") {
			t.Fatalf("%+v", v.Files)
		}
	}
}

func TestDownload_TakesWhatWasReadEarly(t *testing.T) {
	r, v := v2World(t, "former")
	one, two, late := blob(t, 300), blob(t, 900), blob(t, 500)
	h1, h2, h3 := r.put("mine", one), r.put("former", two), r.put("mine", late)
	v = names(v, h1, h2, h1)
	UseV2(&v)
	ReadEarly(nil)
	defer DropEarly()
	eventually(t, "both are read", func() bool { return r.called("download") == 2 })
	downloads(t, h1, one)
	downloads(t, h2, two)
	if a, ok := AccountOf(h2); !ok || a != "former" {
		t.Fatalf("AccountOf = %q, %v", a, ok)
	}
	if n := r.called("download"); n != 2 {
		t.Fatalf("%d downloads", n)
	}
	downloads(t, h3, late)
	downloads(t, h1, one)
	if n := r.called("download"); n != 4 {
		t.Fatalf("%d downloads: one read early is handed over once", n)
	}
}

func TestDownload_ReadsAgainWhatCouldNotBeReadEarly(t *testing.T) {
	was := ReadBackoff
	ReadBackoff = time.Millisecond
	defer func() { ReadBackoff = was }()
	r, v := v2World(t)
	data := blob(t, 300)
	h := r.put("mine", data)
	v = names(v, h, common.Hash{1})
	r.hotStatus, r.hotRefuse = 401, &relaywire.Error{Code: "Unauthenticated", Reason: "ACCOUNT", AccountReason: "key_unknown"}
	UseV2(&v)
	ReadEarly(nil)
	defer DropEarly()
	eventually(t, "both were tried", func() bool { return r.called("ticket") == 2 })
	r.mu.Lock()
	r.hotRefuse = nil
	r.mu.Unlock()
	downloads(t, h, data)
	if _, err := Download(context.Background(), common.Hash{1}.Hex(), Location{V2: true}); !NotThere(err) {
		t.Fatalf("err = %v", err)
	}
}

func TestReadEarly_LeavesOutWhatIsTooMuchAndWhatWasAskedForMeanwhile(t *testing.T) {
	r, v := v2World(t)
	v.Files = append(v.Files, NamedFile{Hash: r.put("mine", blob(t, 10)), Size: earlyBytes + 1})
	first := map[common.Hash][]byte{}
	for range earlyAtOnce + 3 {
		data := blob(t, 64)
		h := r.put("mine", data)
		first[h] = data
		v.Files = append(v.Files, NamedFile{Hash: h, Size: 64})
	}
	UseV2(&v)
	r.mu.Lock()
	ReadEarly(nil)
	last := v.Files[len(v.Files)-1].Hash
	time.Sleep(50 * time.Millisecond)
	if _, ok := takeEarly(context.Background(), last); ok {
		t.Fatal("it was not read yet")
	}
	r.mu.Unlock()
	defer DropEarly()
	eventually(t, "the others are read", func() bool { return r.called("download") == earlyAtOnce+2 })
	time.Sleep(20 * time.Millisecond)
	if n := r.called("download"); n != earlyAtOnce+2 {
		t.Fatalf("%d downloads", n)
	}
	downloads(t, last, first[last])
}

func TestDropEarly_KeepsNothingAndNobodyWaiting(t *testing.T) {
	r, v := v2World(t)
	data := blob(t, 300)
	h := r.put("mine", data)
	v = names(v, h)
	UseV2(&v)
	r.mu.Lock()
	ReadEarly(nil)
	time.Sleep(20 * time.Millisecond)
	got := make(chan bool)
	go func() {
		_, ok := takeEarly(context.Background(), h)
		got <- ok
	}()
	time.Sleep(20 * time.Millisecond)
	DropEarly()
	select {
	case ok := <-got:
		if ok {
			t.Fatal("a read that was cut off gave a file")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("somebody still waits for a read that was dropped")
	}
	r.mu.Unlock()
	downloads(t, h, data)
	ReadEarly(nil)
	DropEarly()
	early.Lock()
	defer early.Unlock()
	if early.reads != nil || early.end != nil {
		t.Fatal("something is kept")
	}
}

func handsOver(files ...FileAhead) Ahead {
	return func(_ context.Context, take func(FileAhead)) error {
		for _, f := range files {
			take(f)
		}
		return nil
	}
}

func TestReadEarly_TakesWhatTheAttestorHandsOver(t *testing.T) {
	r, v := v2World(t, "former")
	one, two, late := blob(t, 300), blob(t, 0), blob(t, 500)
	h1, h2, h3 := r.put("mine", one), r.put("former", two), r.put("former", late)
	v = names(v, h1, h2, h3)
	v.Files[2].Account = "former"
	UseV2(&v)
	ReadEarly(handsOver(
		FileAhead{Hash: h2, Account: "former", Chunk: fakeChunk, Body: two},
		FileAhead{Hash: h1, Account: "mine", Chunk: fakeChunk, Body: one},
		FileAhead{Hash: common.Hash{9}, Account: "mine", Chunk: fakeChunk, Body: one},
	))
	defer DropEarly()
	eventually(t, "what was left out is read from the storage", func() bool { return r.called("download") == 1 })
	downloads(t, h1, one)
	downloads(t, h2, two)
	downloads(t, h3, late)
	if tickets, read := r.called("ticket"), r.called("download"); tickets != 1 || read != 1 {
		t.Fatalf("%d tickets, %d downloads: the key of the file's account is the first one tried", tickets, read)
	}
	for h, want := range map[common.Hash]string{h1: "mine", h2: "former", h3: "former"} {
		if a, ok := AccountOf(h); !ok || a != want {
			t.Fatalf("AccountOf(%s) = %q, %v", h, a, ok)
		}
	}
}

func TestReadEarly_TakesNothingButTheFileItself(t *testing.T) {
	data := []byte("the file")
	for what, change := range map[string]func(f *FileAhead){
		"other bytes":            func(f *FileAhead) { f.Body = []byte("the fill") },
		"a part of it":           func(f *FileAhead) { f.Body = f.Body[:3] },
		"another chunk size":     func(f *FileAhead) { f.Chunk = 2 * fakeChunk },
		"no chunk size":          func(f *FileAhead) { f.Chunk = 0 },
		"a chunk size below 0":   func(f *FileAhead) { f.Chunk = -1 },
		"a chunk size too large": func(f *FileAhead) { f.Chunk = 1 << 40 },
		"an account not told":    func(f *FileAhead) { f.Account = "another" },
	} {
		t.Run(what, func(t *testing.T) {
			r, v := v2World(t)
			h := r.put("mine", data)
			v = names(v, h)
			UseV2(&v)
			f := FileAhead{Hash: h, Account: "mine", Chunk: fakeChunk, Body: data}
			change(&f)
			ReadEarly(handsOver(f))
			defer DropEarly()
			downloads(t, h, data)
			if n := r.called("download"); n != 1 {
				t.Fatalf("%d downloads", n)
			}
			if a, _ := AccountOf(h); a != "mine" {
				t.Fatalf("AccountOf = %q", a)
			}
		})
	}
}

func TestReadEarly_WhoWaitsReadsItselfWhenTheAttestorBreaksOff(t *testing.T) {
	r, v := v2World(t)
	waited, idle := blob(t, 300), blob(t, 400)
	h1, h2 := r.put("mine", waited), r.put("mine", idle)
	v = names(v, h1, h2)
	UseV2(&v)
	broke := make(chan struct{})
	ReadEarly(func(ctx context.Context, take func(FileAhead)) error {
		<-broke
		return errors.New("it broke off")
	})
	defer DropEarly()
	got := make(chan bool)
	go func() {
		_, ok := takeEarly(context.Background(), h1)
		got <- ok
	}()
	eventually(t, "somebody waits", func() bool { early.Lock(); defer early.Unlock(); return early.reads[h1] == nil })
	select {
	case <-got:
		t.Fatal("it did not wait for the attestor")
	case <-time.After(30 * time.Millisecond):
	}
	if n := r.called("ticket"); n != 0 {
		t.Fatalf("%d tickets while the attestor still answers", n)
	}
	close(broke)
	select {
	case ok := <-got:
		if ok {
			t.Fatal("it was given a file that never came")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("somebody still waits")
	}
	eventually(t, "the other is read from the storage", func() bool { return r.called("download") == 1 })
	downloads(t, h2, idle)
	downloads(t, h1, waited)
	if n := r.called("download"); n != 2 {
		t.Fatalf("%d downloads", n)
	}
}

func TestDropEarly_EndsWhatTheAttestorSends(t *testing.T) {
	r, v := v2World(t)
	data := blob(t, 300)
	h := r.put("mine", data)
	v = names(v, h, common.Hash{1})
	UseV2(&v)
	ended := make(chan struct{})
	ReadEarly(func(ctx context.Context, take func(FileAhead)) error {
		defer close(ended)
		<-ctx.Done()
		return ctx.Err()
	})
	got := make(chan bool)
	go func() {
		_, ok := takeEarly(context.Background(), h)
		got <- ok
	}()
	eventually(t, "somebody waits", func() bool { early.Lock(); defer early.Unlock(); return early.reads[h] == nil })
	DropEarly()
	for _, ch := range []<-chan struct{}{ended, asSignal(got)} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("something goes on after the end")
		}
	}
	time.Sleep(20 * time.Millisecond)
	if n := r.called("ticket"); n != 0 {
		t.Fatalf("%d tickets after the end", n)
	}
	downloads(t, h, data)
}

func asSignal(got <-chan bool) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		<-got
		close(done)
	}()
	return done
}
