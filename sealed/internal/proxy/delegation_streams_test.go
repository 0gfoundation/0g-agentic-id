package proxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/delegation"
	"seal-verify/internal/framework"
	"seal-verify/internal/state"
)

func streamingServer(t *testing.T, upstream, owner string) (*Server, string) {
	t.Helper()
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ag := state.New()
	sealID := strings.Repeat("ab", 32)
	ag.Set(crypto.FromECDSA(priv), upstream, sealID, owner, "30", "0x"+strings.Repeat("11", 32), delegationChainID, delegationContract.Hex(), "")
	s := New(ag, "")
	s.SetOwnerSince(0, true)
	freshRevocations(t, s)
	s.adapter = authBridgeAdapter{}
	s.fwRoutes = []framework.Route{{Prefix: "/v1/", Kind: "chat", Auth: "bearer"}}
	s.SetBootOwner(owner)
	return s, sealID
}

func recordFront(t *testing.T, s *Server) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleProxy)
	front := httptest.NewServer(s.corsMiddleware(s.ownerGate(mux)))
	t.Cleanup(front.Close)
	return front
}

func sseUpstream(t *testing.T) (*httptest.Server, <-chan struct{}) {
	t.Helper()
	opened := make(chan struct{}, 16)
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		io.WriteString(w, "data: open\n\n")
		w.(http.Flusher).Flush()
		opened <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(func() {
		close(release)
		up.Close()
	})
	return up, opened
}

func revokingAttestor(t *testing.T, id string, cutoff int64) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/delegations/revoked" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"revoked": []string{id}, "session_cutoff": cutoff, "as_of": time.Now().Unix()})
	}))
	t.Cleanup(ts.Close)
	t.Setenv("ATTESTOR_ALLOW_UNPINNED_DEV", "true")
	return ts
}

func recordStream(t *testing.T, front *httptest.Server, opened <-chan struct{}, token string) *bufio.Reader {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, front.URL+"/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		resp.Body.Close()
		t.Fatalf("stream under the record: want a 200 event stream, got %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	t.Cleanup(func() { resp.Body.Close() })
	select {
	case <-opened:
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream never saw the stream")
	}
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "data: open\n" {
		t.Fatalf("the stream under the record must be open before the record ends: %q %v", line, err)
	}
	return br
}

func streamEnds(t *testing.T, what string, body io.Reader) {
	t.Helper()
	ended := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, body)
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatalf("%s: the stream under the record stayed open", what)
	}
}

func TestStreamUnderARecordEndsWithinOnePullOfItsRevocation(t *testing.T) {
	up, opened := sseUpstream(t)
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := streamingServer(t, up.URL, k.owner)
	body := recordStream(t, recordFront(t, s), opened, mintedBearer(t, k, s, sealID))
	revoking := revokingAttestor(t, k.recordID, 0)
	s.RefreshDelegationState(context.Background(), revoking.URL)
	streamEnds(t, "revoked by a pull", body)
	waitFor(t, "the ended request to leave the proxy's holds", func() bool {
		s.delegationHoldMu.Lock()
		defer s.delegationHoldMu.Unlock()
		return len(s.delegationHolds) == 0
	})
}

func TestStreamUnderASessionRecordEndsWithTheCutoff(t *testing.T) {
	up, opened := sseUpstream(t)
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := streamingServer(t, up.URL, k.owner)
	body := recordStream(t, recordFront(t, s), opened, mintedBearer(t, k, s, sealID))
	s.RefreshDelegationState(context.Background(), revokingAttestor(t, "0x"+strings.Repeat("ee", 32), k.issuedAt+1).URL)
	streamEnds(t, "covered by a sign-out-everywhere cutoff", body)
}

func TestStreamUnderARecordEndsAtItsExpiry(t *testing.T) {
	up, opened := sseUpstream(t)
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	k.expiresAt = time.Now().Unix() + 3
	s, sealID := streamingServer(t, up.URL, k.owner)
	body := recordStream(t, recordFront(t, s), opened, mintedBearer(t, k, s, sealID))
	streamEnds(t, "expired", body)
}

func TestUpgradeUnderARecordEndsWithItsRevocation(t *testing.T) {
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					io.WriteString(c, "echo:"+line)
				}
			}(c)
		}
	}()
	k := newDelegationKeys(t)
	k.permissions = delegation.SessionPreset
	s, sealID := streamingServer(t, "http://"+up.Addr().String(), k.owner)
	token := mintedBearer(t, k, s, sealID)
	front := recordFront(t, s)

	c, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "GET /v1/ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nAuthorization: Bearer %s\r\n\r\n",
		base64.StdEncoding.EncodeToString(nonce), token)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", err, resp)
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(c, "before\n")
	if line, _ := br.ReadString('\n'); line != "echo:before\n" {
		t.Fatalf("before the pull: %q", line)
	}

	s.RefreshDelegationState(context.Background(), revokingAttestor(t, k.recordID, 0).URL)
	io.WriteString(c, "after\n")
	if line, _ := br.ReadString('\n'); line == "echo:after\n" {
		t.Fatal("an upgraded connection under a revoked record was still relayed after the pull")
	}
}
