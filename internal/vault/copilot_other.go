//go:build !linux

package vault

// NewLinuxCopilotOS is available only on Linux hosts with Secret Service.
func NewLinuxCopilotOS(string, string, string) (*OS, error) {
	return nil, ErrUnavailable
}
