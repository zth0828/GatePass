//go:build !windows

package config

import (
	"fmt"
	"os"
	"syscall"
)

// VerifyRootOwned checks that path exists, is a regular file owned by uid 0 (root),
// and is not writable by group or others (mode & 0022 == 0).
func VerifyRootOwned(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s has insecure permissions %#o (must not be group/world writable)", path, fi.Mode().Perm())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot inspect owner of %s", path)
	}
	if st.Uid != 0 {
		return fmt.Errorf("%s must be owned by root (uid 0), got uid %d", path, st.Uid)
	}
	return nil
}

// VerifyRootOwnedDir checks that dir exists, is a directory owned by uid 0 (root),
// and is not writable by group or others (mode & 0022 == 0). If strictPrivate is true,
// it also rejects any group or other permission bits (mode & 0077 != 0).
func VerifyRootOwnedDir(dir string, strictPrivate bool) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("stat dir %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	mask := os.FileMode(0o022)
	if strictPrivate {
		mask = 0o077
	}
	if fi.Mode().Perm()&mask != 0 {
		return fmt.Errorf("%s has insecure directory permissions %#o", dir, fi.Mode().Perm())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot inspect owner of %s", dir)
	}
	if st.Uid != 0 {
		return fmt.Errorf("%s must be owned by root (uid 0), got uid %d", dir, st.Uid)
	}
	return nil
}
