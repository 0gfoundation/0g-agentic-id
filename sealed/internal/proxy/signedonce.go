package proxy

import (
	"encoding/json"

	"seal-verify/internal/logger"
	"seal-verify/internal/privsep"
)

// signedOnce keeps the owner-signed requests a route acted on, keyed on the
// signed message, so one signed request acts once: a replay inside the auth
// window is refused. With a record path the keys are kept in that file too,
// root-only, so a sealed started later refuses them as well. The caller
// holds its own lock around every call.
type signedOnce struct {
	used   map[string]int64
	record string
}

// setRecord keeps the keys in the file at path ("" keeps them in memory
// only).
func (o *signedOnce) setRecord(path string) {
	o.record = path
	o.used = nil
}

// load returns the map of used keys, read from the record the first time.
func (o *signedOnce) load() map[string]int64 {
	if o.used != nil {
		return o.used
	}
	o.used = map[string]int64{}
	if o.record == "" {
		return o.used
	}
	b, err := privsep.ReadFile(o.record, 1<<20)
	if err != nil {
		return o.used
	}
	if err := json.Unmarshal(b, &o.used); err != nil || o.used == nil {
		o.used = map[string]int64{}
	}
	return o.used
}

// seen reports whether key was acted on before. A key older than
// 2×authWindowSec is forgotten: its message no longer passes verifyOwnerSig.
func (o *signedOnce) seen(key string, now int64) bool {
	used := o.load()
	for k, at := range used {
		if now-at > 2*authWindowSec {
			delete(used, k)
		}
	}
	_, ok := used[key]
	return ok
}

// keep records key as acted on at now, and writes the record.
func (o *signedOnce) keep(key string, now int64) {
	o.load()[key] = now
	if o.record == "" {
		return
	}
	b, err := json.Marshal(o.used)
	if err == nil {
		err = privsep.WriteFile(o.record, b, 0o600)
	}
	if err != nil {
		logger.Logf("proxy: keep the used signed request in %s: %v", o.record, err)
	}
}
