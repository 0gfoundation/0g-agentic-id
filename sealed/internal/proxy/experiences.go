package proxy

import (
	"encoding/json"
	"net/http"
)

func (s *Server) handleSkillExperiences(w http.ResponseWriter, r *http.Request) {
	host := s.getServiceHost()
	if host == nil {
		writeJSON(w, 503, map[string]any{"ok": false, "code": "unavailable", "error": "service hosting is unavailable here"})
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, 200, map[string]any{"ok": true, "queued": host.QueuedExperiences()})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeSignError(w, 405, "GET or POST only")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
	var req struct {
		Action  string `json:"action"`
		Boot    string `json:"boot"`
		Through int64  `json:"through"`
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&req); err != nil || (req.Action != "take" && req.Action != "ack") {
		writeSignError(w, 400, `the body is {"action":"take"} or {"action":"ack","boot":…,"through":…}`)
		return
	}
	if req.Action == "ack" {
		removed, err := host.AckExperiences(req.Boot, req.Through)
		if err != nil {
			writeJSON(w, 409, map[string]any{"ok": false, "code": "stale", "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "removed": removed})
		return
	}
	b := host.TakeExperiences()
	writeJSON(w, 200, map[string]any{"ok": true, "boot": b.Boot, "experiences": b.Experiences, "dropped": b.Dropped, "limited": b.Limited})
}
