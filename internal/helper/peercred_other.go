//go:build !windows && !darwin && !freebsd && !openbsd && !netbsd && !linux

package helper

import "errors"

func getPeerUID(_ int) (uint32, error) {
	return 0, errors.New("unix peer credential verification is not supported on this OS")
}
