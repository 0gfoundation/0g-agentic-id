package proxy

import (
	"encoding/json"
	"net/http"
)

// /skill-experiences on the sign socket: the reports of hirers' jobs that ran
// on the agent's skills (servicehost/experience.go), for the owner Harness's
// skill proposals. Taking them empties sealed's queue; the Harness keeps
// them from there.
//
//	GET  /skill-experiences                  how many are queued
//	POST /skill-experiences {"action":"take"} every queued report, oldest first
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
		Action string `json:"action"`
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&req); err != nil || req.Action != "take" {
		writeSignError(w, 400, `the body is {"action":"take"}`)
		return
	}
	items, dropped := host.TakeExperiences()
	writeJSON(w, 200, map[string]any{"ok": true, "experiences": items, "dropped": dropped})
}
