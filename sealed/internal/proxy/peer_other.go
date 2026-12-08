//go:build !linux

package proxy

import (
	"net"

	"seal-verify/internal/servicehost"
)

// peerPID needs SO_PEERCRED (Linux); elsewhere the peer is unknown.
func peerPID(net.Conn) int { return 0 }

// peerCaller needs SO_PEERCRED (Linux); elsewhere no peer is identified.
func peerCaller(net.Conn) (servicehost.SkillPluginCaller, bool) {
	return servicehost.SkillPluginCaller{}, false
}
