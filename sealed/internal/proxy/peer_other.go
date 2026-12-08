//go:build !linux

package proxy

import "net"

// peerPID needs SO_PEERCRED (Linux); elsewhere the peer is unknown.
func peerPID(net.Conn) int { return 0 }
