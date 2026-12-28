//go:build !windows

package secdesk

// DecodeOutput returns raw bytes as a UTF-8 string on non-Windows platforms.
func DecodeOutput(raw []byte) string {
	return string(raw)
}
