package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"

	"seal-verify/internal/servicehost"
)

// /skill-plugins on the sign socket: the owner Harness's skill plugins
// (servicehost.SkillPlugins). The Harness loads a skill's plugin, calls its
// hooks and unloads it here; the plugin code runs confined, at a service
// identity, never in the Harness. It is no MCP tool: the model has no tool
// that reaches it. A plugin set belongs to the process at the other end of
// the connection (its PID and start time from SO_PEERCRED), so another agent
// process that reaches the socket gets a set of its own and cannot change the
// Harness's; a set stops when its process ends.
//
//	GET  /skill-plugins                               the caller's loaded plugins
//	POST /skill-plugins {"action":"load","skill":S}   start S's plugin as it is on disk now
//	POST /skill-plugins {"action":"call","skill":S,"hook":H,"payload":{…},"timeout_ms":N}
//	POST /skill-plugins {"action":"unload","skill":S}
//	POST /skill-plugins {"action":"reset"}            stop every plugin of the caller
//	POST /skill-plugins {"action":"trial","proposal":P,"skill":S}
//	                                                  start S's plugin as skill proposal P would
//	                                                  install it, then stop it: whether it loads
//
// Every outcome of a well-formed request is HTTP 200 with "ok"; a failure
// carries the code and message of servicehost.SkillPluginError.

func (s *Server) SetSkillPlugins(p *servicehost.SkillPlugins) {
	s.mu.Lock()
	s.skillPlugins = p
	s.mu.Unlock()
}

func (s *Server) getSkillPlugins() *servicehost.SkillPlugins {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.skillPlugins
}

// peerCallerKey carries the sign socket connection's peer, identified when
// the connection was accepted (signConnContext).
type peerCallerKey struct{}

// signConnContext identifies each sign socket connection's peer process (its
// PID and start time) once, at accept: a later request on the connection is
// that process's, whatever happened to the PID since.
func signConnContext(ctx context.Context, c net.Conn) context.Context {
	if caller, ok := peerCaller(c); ok {
		ctx = context.WithValue(ctx, peerCallerKey{}, caller)
	}
	return ctx
}

// skillPluginCaller is the process that sent r; ok is false when its
// connection's peer could not be identified, and such a request is refused.
func skillPluginCaller(r *http.Request) (servicehost.SkillPluginCaller, bool) {
	c, ok := r.Context().Value(peerCallerKey{}).(servicehost.SkillPluginCaller)
	return c, ok && c.PID > 0
}

// skillPluginLoadTimeout bounds one load request (reading, staging, the
// runner's start).
const skillPluginLoadRequestTimeout = 30 * time.Second

func (s *Server) handleSkillPlugins(w http.ResponseWriter, r *http.Request) {
	p := s.getSkillPlugins()
	if p == nil {
		writeJSON(w, 503, map[string]any{"ok": false, "code": servicehost.SkillPluginUnavailable, "error": "skill plugins are unavailable here"})
		return
	}
	caller, known := skillPluginCaller(r)
	if !known {
		writeJSON(w, 403, map[string]any{"ok": false, "code": servicehost.SkillPluginInvalid, "error": "the calling process could not be identified"})
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, 200, map[string]any{"ok": true, "plugins": p.List(caller)})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeSignError(w, 405, "GET or POST only")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, servicehost.MaxSkillPluginPayload+64<<10)
	var req struct {
		Action    string          `json:"action"`
		Skill     string          `json:"skill"`
		Proposal  string          `json:"proposal"`
		Hook      string          `json:"hook"`
		Payload   json.RawMessage `json:"payload"`
		TimeoutMS int             `json:"timeout_ms"`
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&req); err != nil {
		writeSignError(w, 400, "invalid skill plugin request: "+err.Error())
		return
	}
	fail := func(err error) {
		var pe *servicehost.SkillPluginError
		if !errors.As(err, &pe) {
			pe = &servicehost.SkillPluginError{Code: servicehost.SkillPluginFailed, Message: err.Error()}
		}
		writeJSON(w, 200, map[string]any{"ok": false, "code": pe.Code, "error": pe.Message, "detail": pe.Detail, "kept": pe.Kept})
	}
	switch req.Action {
	case "load":
		ctx, cancel := context.WithTimeout(r.Context(), skillPluginLoadRequestTimeout)
		defer cancel()
		info, err := p.Load(ctx, caller, req.Skill)
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "skill": info.Skill, "version": info.Version, "hooks": info.Hooks, "tools": info.Tools, "timeout_ms": info.TimeoutMS})
	case "call":
		payload := req.Payload
		if len(payload) == 0 {
			payload = json.RawMessage("{}")
		}
		result, err := p.Call(r.Context(), caller, req.Skill, req.Hook, payload, time.Duration(req.TimeoutMS)*time.Millisecond)
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "result": result})
	case "trial":
		ctx, cancel := context.WithTimeout(r.Context(), skillPluginLoadRequestTimeout)
		defer cancel()
		info, err := p.Trial(ctx, req.Proposal, req.Skill)
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "skill": info.Skill, "version": info.Version, "hooks": info.Hooks, "tools": info.Tools, "timeout_ms": info.TimeoutMS})
	case "unload":
		p.Unload(caller, req.Skill)
		writeJSON(w, 200, map[string]any{"ok": true})
	case "reset":
		p.Reset(caller)
		writeJSON(w, 200, map[string]any{"ok": true})
	default:
		writeSignError(w, 400, "action must be load, call, unload, reset or trial")
	}
}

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
		writeJSON(w, 503, map[string]any{"ok": false, "code": servicehost.SkillPluginUnavailable, "error": "service hosting is unavailable here"})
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
