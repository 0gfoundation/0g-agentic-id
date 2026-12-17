package credentials

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"seal-verify/internal/credproxy"
)

const maxSocketBody = 64 << 10

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, e *credproxy.Error) {
	body := map[string]string{"code": e.Code, "message": e.Message}
	if e.Code == CodePending {
		body = map[string]string{"code": e.Code, "auth_req_id": e.Message, "message": "waiting for the owner to decide; send the same request again once decided"}
	}
	writeJSON(w, e.Status, body)
}

func readJSON(r *http.Request, v any) *credproxy.Error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxSocketBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return &credproxy.Error{Status: http.StatusBadRequest, Code: "bad_request", Message: "invalid JSON body: " + err.Error()}
	}
	return nil
}

// HarnessHandler serves /run/seal-cred.sock: list, token requests, wallet
// signatures, requests for the owner, deleting derived entries, and events.
// It never returns a value. For a framework that mounts the runtime's
// tools, its endpoints are also tools of the sign socket's MCP server
// (Tools).
func (s *Store) HarnessHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /credentials", func(w http.ResponseWriter, r *http.Request) {
		list := s.List()
		if list == nil {
			list = []EntryInfo{}
		}
		writeJSON(w, http.StatusOK, list)
	})
	// git's credential helper: the username and the placeholder for host,
	// in git's own key=value form.
	mux.HandleFunc("GET /credentials/git", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		ownerGroup := holderKey(s.owner)
		s.mu.Unlock()
		user, name, ok := s.reg.BasicFor(r.URL.Query().Get("host"), ownerGroup)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "username="+user+"\npassword="+credproxy.Placeholder(name)+"\n")
	})
	mux.HandleFunc("POST /credentials/token", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Name   string            `json:"name"`
			Params map[string]string `json:"params"`
		}
		if e := readJSON(r, &in); e != nil {
			writeErr(w, e)
			return
		}
		out, e := s.Token(r.Context(), in.Name, in.Params)
		if e != nil {
			writeErr(w, e)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"entries": out})
	})
	mux.HandleFunc("POST /credentials/sign", func(w http.ResponseWriter, r *http.Request) {
		var in SignRequest
		if e := readJSON(r, &in); e != nil {
			writeErr(w, e)
			return
		}
		out, e := s.WalletSign(r.Context(), in)
		if e != nil {
			writeErr(w, e)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("POST /credentials/request", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Op     string `json:"op"`
			Name   string `json:"name"`
			Preset string `json:"preset,omitempty"`
			URL    string `json:"url,omitempty"`
			Site   string `json:"site,omitempty"`
			Reason string `json:"reason"`
		}
		if e := readJSON(r, &in); e != nil {
			writeErr(w, e)
			return
		}
		params := map[string]string{}
		if in.Preset != "" {
			params["preset"] = in.Preset
		}
		if in.URL != "" {
			params["url"] = in.URL
		}
		if in.Site != "" {
			params["site"] = in.Site
		}
		p, e := s.Request(in.Op, in.Name, params, in.Reason)
		if e != nil {
			writeErr(w, e)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"auth_req_id": p.AuthReqID, "expires_at": p.ExpiresAt})
	})
	// The agent's browser saves a web login's state here, and answers an
	// owner login with its standby link (or how it ended).
	mux.HandleFunc("POST /credentials/browser", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Name    string          `json:"name"`
			State   json.RawMessage `json:"state"`
			Login   string          `json:"login,omitempty"`
			Cleared []string        `json:"cleared,omitempty"`
			// Renew: the site changed the login saved at Base (RenewBrowser).
			Renew bool  `json:"renew,omitempty"`
			Base  int64 `json:"base,omitempty"`
		}
		if e := readJSON(r, &in); e != nil {
			writeErr(w, e)
			return
		}
		var info *EntryInfo
		var e *credproxy.Error
		if in.Renew {
			info, e = s.RenewBrowser(r.Context(), strings.TrimSpace(in.Name), in.State, in.Base)
		} else {
			info, e = s.SaveBrowser(r.Context(), strings.TrimSpace(in.Name), in.State, in.Login, in.Cleared)
		}
		if e != nil {
			writeErr(w, e)
			return
		}
		writeJSON(w, http.StatusOK, info)
	})
	// Whose agent this is: the browser keeps nothing of a previous owner's
	// (its standby link, sandbox-only logins) across its own restarts.
	mux.HandleFunc("GET /credentials/owner", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		owner := s.owner
		s.mu.Unlock()
		if owner == (common.Address{}) {
			writeErr(w, &credproxy.Error{Status: http.StatusServiceUnavailable, Code: "owner_unknown", Message: "the owner is not known yet"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"owner": owner.Hex()})
	})
	mux.HandleFunc("POST /credentials/browser/handoff", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Login string `json:"login"`
			URL   string `json:"url,omitempty"`
			Ended string `json:"ended,omitempty"`
		}
		if e := readJSON(r, &in); e != nil {
			writeErr(w, e)
			return
		}
		if (in.URL == "") == (in.Ended == "") {
			writeErr(w, &credproxy.Error{Status: http.StatusBadRequest, Code: "bad_request", Message: "give url or ended"})
			return
		}
		if e := s.BrowserHandoff(in.Login, in.URL, in.Ended); e != nil {
			writeErr(w, e)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("DELETE /credentials/{name}", func(w http.ResponseWriter, r *http.Request) {
		if err := s.DeleteDerived(r.PathValue("name")); err != nil {
			var ce *credproxy.Error
			if errors.As(err, &ce) {
				writeErr(w, ce)
				return
			}
			writeErr(w, &credproxy.Error{Status: http.StatusInternalServerError, Code: "internal", Message: "delete failed"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
		if wait < 0 || wait > 60 {
			wait = 30
		}
		ev := s.Events(r.Context(), after, time.Duration(wait)*time.Second)
		if ev == nil {
			ev = []Event{}
		}
		writeJSON(w, http.StatusOK, ev)
	})
	return mux
}

// RevealHandler serves /run/seal-cred-reveal.sock, the only place a value
// leaves sealed. It is a socket of its own so that a harness running its
// tools as another user could keep it from them; today both sockets belong
// to the agent user, which the tools run as too.
func (s *Store) RevealHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /credentials/reveal", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Name   string `json:"name"`
			Reason string `json:"reason"`
		}
		if e := readJSON(r, &in); e != nil {
			writeErr(w, e)
			return
		}
		value, e := s.Reveal(r.Context(), strings.TrimSpace(in.Name), in.Reason)
		if e != nil {
			writeErr(w, e)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"value": string(value)})
	})
	mux.Handle("POST /mcp", s.revealMCP(mux))
	return mux
}
