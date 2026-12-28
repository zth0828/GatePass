//go:build linux

package helper

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// getPeerUID returns the kernel-authenticated effective UID of the peer connected
// to the Unix domain socket file descriptor fd.
func getPeerUID(fd int) (uint32, error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, fmt.Errorf("getsockopt SO_PEERCRED: %w", err)
	}
	return cred.Uid, nil
}
