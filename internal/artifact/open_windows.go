//go:build windows

package artifact

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// openForStaging opens path read-only with FILE_SHARE_READ only (explicitly omitting
// FILE_SHARE_WRITE and FILE_SHARE_DELETE) and FILE_FLAG_OPEN_REPARSE_POINT so concurrent
// writers cannot modify, rename, or symlink-swap the file during copy-and-hash staging.
func openForStaging(path string) (*os.File, error) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		ptr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// verifyStageRoot checks that stageRoot exists and is a directory on Windows.
// Strict SYSTEM + Administrators ACLs (no Users ACE) are enforced by scripts/install-windows.ps1.
func verifyStageRoot(stageRoot string) error {
	fi, err := os.Stat(stageRoot)
	if err != nil {
		return fmt.Errorf("stat stage root %s: %w", stageRoot, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("stage root %s is not a directory", stageRoot)
	}
	return nil
}

// isRootOnlyAncestorChain conservatively returns false on Windows so all bound
// artifacts are copied and hashed into the SYSTEM-only staging directory.
func isRootOnlyAncestorChain(_ string) bool {
	return false
}
