// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

const (
	ioctlTCGETS     uintptr = 0x5401
	ioctlTCSETS     uintptr = 0x5402
	ioctlTIOCGPTN   uintptr = 0x80045430
	ioctlTIOCSPTLCK uintptr = 0x40045431

	termiosIGNBRK uint32 = 0x0001
	termiosBRKINT uint32 = 0x0002
	termiosPARMRK uint32 = 0x0008
	termiosISTRIP uint32 = 0x0020
	termiosINLCR  uint32 = 0x0040
	termiosIGNCR  uint32 = 0x0080
	termiosICRNL  uint32 = 0x0100
	termiosIXON   uint32 = 0x0400
	termiosOPOST  uint32 = 0x0001
	termiosISIG   uint32 = 0x0001
	termiosICANON uint32 = 0x0002
	termiosECHO   uint32 = 0x0008
	termiosECHONL uint32 = 0x0040
	termiosIEXTEN uint32 = 0x8000
	termiosCSIZE  uint32 = 0x0030
	termiosPARENB uint32 = 0x0100
	termiosCS8    uint32 = 0x0030
)

func openPTY(raw bool) (master *os.File, slave *os.File, err error) {
	mfd, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	masterFile := os.NewFile(uintptr(mfd), "/dev/ptmx")
	cleanupMaster := true
	defer func() {
		if cleanupMaster && masterFile != nil {
			_ = masterFile.Close()
		}
	}()
	master = masterFile

	var unlock int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), ioctlTIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		return nil, nil, errno
	}
	var ptyNo uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), ioctlTIOCGPTN, uintptr(unsafe.Pointer(&ptyNo))); errno != 0 {
		return nil, nil, errno
	}

	slavePath := fmt.Sprintf("/dev/pts/%d", ptyNo)
	sfd, err := syscall.Open(slavePath, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	slave = os.NewFile(uintptr(sfd), slavePath)

	if raw {
		var tio syscall.Termios
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), ioctlTCGETS, uintptr(unsafe.Pointer(&tio))); errno != 0 {
			_ = slave.Close()
			return nil, nil, errno
		}
		tio.Iflag &^= termiosIGNBRK | termiosBRKINT | termiosPARMRK | termiosISTRIP | termiosINLCR | termiosIGNCR | termiosICRNL | termiosIXON
		tio.Oflag &^= termiosOPOST
		tio.Lflag &^= termiosECHO | termiosECHONL | termiosICANON | termiosISIG | termiosIEXTEN
		tio.Cflag &^= termiosCSIZE | termiosPARENB
		tio.Cflag |= termiosCS8
		tio.Cc[6] = 1 // VMIN
		tio.Cc[5] = 0 // VTIME
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), ioctlTCSETS, uintptr(unsafe.Pointer(&tio))); errno != 0 {
			_ = slave.Close()
			return nil, nil, errno
		}
	}

	cleanupMaster = false
	return master, slave, nil
}

type ptyMasterReader struct {
	f *os.File
}

func (r *ptyMasterReader) Read(p []byte) (int, error) {
	n, err := r.f.Read(p)
	if err != nil && errors.Is(err, syscall.EIO) {
		return n, io.EOF
	}
	return n, err
}

func shellExecutable() string {
	if _, err := os.Stat("/system/bin/sh"); err == nil {
		return "/system/bin/sh"
	}
	return "/bin/sh"
}

type localCommand struct {
	cmd       *exec.Cmd
	master    *os.File
	stdinPipe io.WriteCloser
	stdout    io.Reader
	stderr    io.Reader
	rawPTY    bool
	closeOnce sync.Once
}

func (c *localCommand) WriteStdin(p []byte) (int, error) {
	if c.master != nil {
		return c.master.Write(p)
	}
	if c.stdinPipe != nil {
		return c.stdinPipe.Write(p)
	}
	return 0, io.ErrClosedPipe
}

func (c *localCommand) CloseStdin() error {
	var err error
	c.closeOnce.Do(func() {
		if c.stdinPipe != nil {
			err = c.stdinPipe.Close()
		} else if c.master != nil && !c.rawPTY {
			_, err = c.master.Write([]byte{0x04})
		}
	})
	return err
}

func (c *localCommand) Stdout() io.Reader { return c.stdout }
func (c *localCommand) Stderr() io.Reader { return c.stderr }

func (c *localCommand) Wait() (int, error) {
	err := c.cmd.Wait()
	if c.master != nil {
		_ = c.master.Close()
	}
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ExitCode()
		if code < 0 {
			return 1, nil
		}
		return code, nil
	}
	return 1, err
}

func (c *localCommand) Kill() {
	if c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
	if c.master != nil {
		_ = c.master.Close()
	}
}

func startLocalCommand(ctx context.Context, cmdStr string, usePTY bool, rawPTY bool) (runningCmd, error) {
	sh := shellExecutable()
	var cmd *exec.Cmd
	if cmdStr == "" {
		cmd = exec.CommandContext(ctx, sh)
	} else {
		cmd = exec.CommandContext(ctx, sh, "-c", cmdStr)
	}

	if usePTY {
		master, slave, err := openPTY(rawPTY)
		if err != nil {
			return nil, err
		}
		cmd.Stdin = slave
		cmd.Stdout = slave
		cmd.Stderr = slave
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Setsid:  true,
			Setctty: true,
			Ctty:    0,
		}
		if err := cmd.Start(); err != nil {
			_ = slave.Close()
			_ = master.Close()
			return nil, err
		}
		_ = slave.Close()
		return &localCommand{
			cmd:    cmd,
			master: master,
			stdout: &ptyMasterReader{f: master},
			rawPTY: rawPTY,
		}, nil
	}

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		return nil, err
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = stdinPipe.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &localCommand{
		cmd:       cmd,
		stdinPipe: stdinPipe,
		stdout:    stdoutPipe,
		stderr:    stderrPipe,
	}, nil
}
