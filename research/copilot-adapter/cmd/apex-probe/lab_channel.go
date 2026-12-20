package main

import (
	"errors"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

type labChannel struct {
	reader *os.File
	writer *os.File
}

func newLabChannel(input, output *os.File) (*labChannel, error) {
	duplicate := func(file *os.File, name string) (*os.File, error) {
		fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 3)
		if err != nil {
			return nil, err
		}
		if err = unix.SetNonblock(fd, true); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
		return os.NewFile(uintptr(fd), name), nil
	}
	reader, err := duplicate(input, "lab-input")
	if err != nil {
		return nil, err
	}
	writer, err := duplicate(output, "lab-output")
	if err != nil {
		_ = reader.Close()
		return nil, err
	}
	conn := &labChannel{reader: reader, writer: writer}
	if err := conn.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (c *labChannel) Read(p []byte) (int, error)  { return c.reader.Read(p) }
func (c *labChannel) Write(p []byte) (int, error) { return c.writer.Write(p) }
func (c *labChannel) Close() error                { return errors.Join(c.reader.Close(), c.writer.Close()) }
func (*labChannel) LocalAddr() net.Addr           { return labAddr("adapter") }
func (*labChannel) RemoteAddr() net.Addr          { return labAddr("broker") }
func (c *labChannel) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}
func (c *labChannel) SetReadDeadline(t time.Time) error  { return c.reader.SetReadDeadline(t) }
func (c *labChannel) SetWriteDeadline(t time.Time) error { return c.writer.SetWriteDeadline(t) }

type labAddr string

func (labAddr) Network() string  { return "pipe" }
func (a labAddr) String() string { return string(a) }
