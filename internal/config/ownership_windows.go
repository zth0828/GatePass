//go:build windows

package config

import (
	"fmt"
	"os"
)

// VerifyRootOwned on Windows verifies the config exists and is a regular file.
// Full ACL enforcement is configured by scripts/install-windows.ps1 (SYSTEM + Administrators only).
func VerifyRootOwned(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}

// VerifyRootOwnedDir on Windows verifies dir exists and is a directory.
// Full SYSTEM/Administrators ACL enforcement is configured by scripts/install-windows.ps1.
func VerifyRootOwnedDir(dir string, _ bool) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("stat dir %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return nil
}
