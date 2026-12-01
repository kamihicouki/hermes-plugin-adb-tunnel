// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package main

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"sync"
)

type pipeCommand struct {
	cmd       *exec.Cmd
	stdinPipe io.WriteCloser
	stdout    io.Reader
	stderr    io.Reader
	closeOnce sync.Once
}

func (c *pipeCommand) WriteStdin(p []byte) (int, error) { return c.stdinPipe.Write(p) }
func (c *pipeCommand) CloseStdin() error {
	var err error
	c.closeOnce.Do(func() { err = c.stdinPipe.Close() })
	return err
}
func (c *pipeCommand) Stdout() io.Reader { return c.stdout }
func (c *pipeCommand) Stderr() io.Reader { return c.stderr }
func (c *pipeCommand) Wait() (int, error) {
	err := c.cmd.Wait()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, err
}
func (c *pipeCommand) Kill() {
	if c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
}

func startLocalCommand(ctx context.Context, cmdStr string, _ bool, _ bool) (runningCmd, error) {
	var cmd *exec.Cmd
	if cmdStr == "" {
		cmd = exec.CommandContext(ctx, "/bin/sh")
	} else {
		cmd = exec.CommandContext(ctx, "/bin/sh", "-c", cmdStr)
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
	return &pipeCommand{cmd: cmd, stdinPipe: stdinPipe, stdout: stdoutPipe, stderr: stderrPipe}, nil
}
