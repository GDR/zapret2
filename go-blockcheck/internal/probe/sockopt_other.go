//go:build !linux

package probe

import "syscall"

func applySocketMark(_ uint32) func(network, address string, c syscall.RawConn) error {
	return nil
}
