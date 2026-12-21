//go:build !linux

package main

import (
	"errors"
	"io"
)

func copilotTokenCommand([]string, io.Writer) error {
	return errors.New("Copilot trial token provisioning requires Linux Secret Service")
}
