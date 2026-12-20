//go:build !linux

package broker

import "net"

func distinctAdapterChannels(net.Conn, net.Conn) bool { return false }

func distinctAdapterSockets(...net.Conn) bool { return false }
