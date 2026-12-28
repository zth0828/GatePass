//go:build darwin || freebsd || openbsd || netbsd

package helper

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// getPeerUID returns the kernel-authenticated effective UID of the peer connected
// to the Unix domain socket file descriptor fd.
func getPeerUID(fd int) (uint32, error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, fmt.Errorf("getsockopt LOCAL_PEERCRED: %w", err)
	}
	return cred.Uid, nil
}
