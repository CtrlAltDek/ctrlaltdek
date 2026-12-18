package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Access to this socket is operator authority. Keep it off the HTTP listener
// and inside a private directory even during the bind-to-chmod interval.
func listenPairing(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("pairing socket requires a clean absolute path")
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if !dir.IsDir() || dir.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("pairing socket requires a private directory (0700)")
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func servePairing(ln net.Listener, issue func() string, logger *slog.Logger) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		if err = conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err == nil {
			_, err = io.WriteString(conn, issue())
		}
		conn.Close()
		if err != nil {
			logger.Warn("could not deliver local pairing code", "error", err)
		}
	}
}

func requestPairingToken(path string, out io.Writer) error {
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	code, err := io.ReadAll(io.LimitReader(conn, 65))
	if err != nil {
		return err
	}
	if _, err := hex.DecodeString(string(code)); err != nil || len(code) != 64 {
		return errors.New("invalid pairing code from local broker")
	}
	_, err = fmt.Fprintln(out, string(code))
	return err
}
