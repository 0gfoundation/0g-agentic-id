// POST /_seal/merge — the owner starts an upstream merge: a clone takes in
// its source's later versions (docs/clone-merge.md, internal/merge).
// GET /_seal/merge — the current or last merge's status.
//
// POST is owner-signed like /_seal/restart (tag "0GSealMerge", the body
// digest bound into the message, seat-gated) and acts once per signed
// request: a replay inside the auth window is refused (409), across a sealed
// restart too (SetMergeRecord). The body is empty or a JSON object; nothing
// in it is read. 202 with the new merge's status; 409 while a merge runs.
//
// GET is owner-signed like GET /_seal/settings (tag "0GSealMerge", no body
// digest): 200 with the status, 404 before any merge.
//
// Only an adapter whose framework runs owner tasks (0g-harness,
// framework.TaskRunner) merges: elsewhere both answer 400.
package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"

	"seal-verify/internal/framework"
	"seal-verify/internal/merge"
)

// maxMergeBody bounds the request body.
const maxMergeBody = 1024

// MergeRunner runs upstream merges (merge.Service).
type MergeRunner interface {
	Start() (merge.Status, error)
	Last() (merge.Status, bool)
}

// mergeRoute is the route's state: the runner and the signed requests
// already used.
type mergeRoute struct {
	mu     sync.Mutex
	runner MergeRunner
	once   signedOnce
}

// SetMerge installs the runner. Late-bound like the other appliers.
func (s *Server) SetMerge(r MergeRunner) {
	s.merge.mu.Lock()
	defer s.merge.mu.Unlock()
	s.merge.runner = r
}

// SetMergeRecord keeps the signed merge requests used in the file at path,
// root-only, so a sealed started later refuses them too.
func (s *Server) SetMergeRecord(path string) {
	s.merge.mu.Lock()
	defer s.merge.mu.Unlock()
	s.merge.once.setRecord(path)
}

// mergeRunner returns the runner, or writes why there is none.
func (s *Server) mergeRunner(w http.ResponseWriter) (MergeRunner, bool) {
	s.merge.mu.Lock()
	r := s.merge.runner
	s.merge.mu.Unlock()
	if r != nil {
		return r, true
	}
	if a := s.getAdapter(); a != nil {
		if _, ok := a.(framework.TaskRunner); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"code":    "unsupported_framework",
				"message": "upstream merge needs the 0g-harness framework; this agent runs " + a.Name(),
			})
			return nil, false
		}
	}
	http.Error(w, "upstream merge not ready yet", http.StatusServiceUnavailable)
	return nil, false
}

func (s *Server) handleMerge(w http.ResponseWriter, r *http.Request) {
	_, _, sealID, owner, _ := s.agent.Snapshot()
	if sealID == "" {
		http.Error(w, "agent not bootstrapped yet", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		if _, ok := s.verifyOwnerSig(w, r, "0GSealMerge", sealID, owner, ""); !ok {
			return
		}
		runner, ok := s.mergeRunner(w)
		if !ok {
			return
		}
		st, ok := runner.Last()
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"code": "no_merge", "message": "no merge has run on this agent's container"})
			return
		}
		writeJSON(w, http.StatusOK, st)

	case http.MethodPost:
		// A merge ends in a commit of the persona, skills and memory: it
		// belongs to the seat holder.
		if !s.occupancyGate(w, r) {
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxMergeBody+1))
		if err != nil || len(body) > maxMergeBody {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256(body)
		now, ok := s.verifyOwnerSig(w, r, "0GSealMerge", sealID, owner, hex.EncodeToString(sum[:]))
		if !ok {
			return
		}
		if len(body) > 0 {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
				http.Error(w, "body must be empty or a JSON object", http.StatusBadRequest)
				return
			}
		}
		runner, ok := s.mergeRunner(w)
		if !ok {
			return
		}
		// Keyed on the signed message, never on the signature (see compact.go).
		used := sha256.Sum256([]byte(r.Header.Get("X-Auth-Message")))
		usedKey := hex.EncodeToString(used[:])

		s.merge.mu.Lock()
		if s.merge.once.seen(usedKey, now) {
			s.merge.mu.Unlock()
			http.Error(w, "this signed request was already used; sign a fresh one to merge again", http.StatusConflict)
			return
		}
		// Used once whatever Start answers: a request refused while a merge
		// ran must not start another one later.
		s.merge.once.keep(usedKey, now)
		st, err := runner.Start()
		s.merge.mu.Unlock()

		switch {
		case err == nil:
			writeJSON(w, http.StatusAccepted, st)
		case errors.Is(err, merge.ErrBusy):
			writeJSON(w, http.StatusConflict, map[string]any{"code": "merge_in_progress", "message": err.Error(), "merge": st})
		default:
			http.Error(w, "merge failed to start: "+err.Error(), http.StatusInternalServerError)
		}

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
