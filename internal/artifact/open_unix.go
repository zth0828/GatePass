//go:build !windows

package artifact

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// openForStaging opens path read-only without following a symlink on the final path component.
func openForStaging(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

// verifyStageRoot checks that stageRoot is a directory owned by the current effective UID
// (uid 0 when running as root helper) and not writable by group or others (mode & 0022 == 0).
// When running as root, it enforces strict 0700 permissions (mode & 0077 == 0).
func verifyStageRoot(stageRoot string) error {
	fi, err := os.Stat(stageRoot)
	if err != nil {
		return fmt.Errorf("stat stage root %s: %w", stageRoot, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("stage root %s is not a directory", stageRoot)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot inspect owner of stage root %s", stageRoot)
	}
	euid := uint32(os.Geteuid())
	if euid == 0 {
		if st.Uid != 0 {
			return fmt.Errorf("stage root %s must be owned by root (uid 0), got uid %d", stageRoot, st.Uid)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("stage root %s has insecure permissions %#o (must be 0700)", stageRoot, fi.Mode().Perm())
		}
	} else {
		if st.Uid != euid && st.Uid != 0 {
			return fmt.Errorf("stage root %s owned by unexpected uid %d (expected %d)", stageRoot, st.Uid, euid)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("stage root %s has insecure permissions %#o (must not be group/world writable)", stageRoot, fi.Mode().Perm())
		}
	}
	return nil
}

// isRootOnlyAncestorChain reports whether resolvedPath and every ancestor directory up to "/"
// are owned by uid 0 (root) and not writable by group or others (mode & 0022 == 0).
func isRootOnlyAncestorChain(resolvedPath string) bool {
	cur := filepath.Clean(resolvedPath)
	for {
		fi, err := os.Lstat(cur)
		if err != nil {
			return false
		}
		// Never trust a symlink in the chain; resolvedPath must already be canonical.
		if fi.Mode()&os.ModeSymlink != 0 {
			return false
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return false
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return true
		}
		cur = parent
	}
}
