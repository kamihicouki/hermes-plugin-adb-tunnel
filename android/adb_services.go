// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	syncIDSTAT = "STAT"
	syncIDLSTA = "LSTA"
	syncIDLIST = "LIST"
	syncIDSEND = "SEND"
	syncIDRECV = "RECV"
	syncIDDATA = "DATA"
	syncIDDONE = "DONE"
	syncIDOKAY = "OKAY"
	syncIDFAIL = "FAIL"
	syncIDQUIT = "QUIT"

	syncMaxChunk = 64 * 1024
)

type streamChanReader struct {
	s        *adbStream
	connDone <-chan struct{}
	buf      []byte
}

func (r *streamChanReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		select {
		case <-r.s.closedCh:
			return 0, io.EOF
		case <-r.connDone:
			return 0, io.EOF
		case item := <-r.s.inCh:
			if item.close {
				return 0, io.EOF
			}
			r.buf = item.data
		}
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

type streamPacketWriter struct {
	s        *adbStream
	maxWrite int
	sendWRTE func(*adbStream, []byte) bool
}

func (w *streamPacketWriter) Write(p []byte) (int, error) {
	total := 0
	limit := w.maxWrite
	if limit <= 0 || limit > 32*1024 {
		limit = 32 * 1024
	}
	for len(p) > 0 {
		chunk := p
		if len(chunk) > limit {
			chunk = p[:limit]
		}
		buf := make([]byte, len(chunk))
		copy(buf, chunk)
		if !w.sendWRTE(w.s, buf) {
			return total, io.ErrClosedPipe
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func dialLocalForwardTarget(service string) (net.Conn, error) {
	if strings.HasPrefix(service, "tcp:") {
		rest := strings.TrimPrefix(service, "tcp:")
		host := "127.0.0.1"
		portStr := rest
		if strings.Contains(rest, ":") {
			h, p, err := net.SplitHostPort(rest)
			if err != nil {
				return nil, err
			}
			if h != "" {
				host = h
			}
			portStr = p
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, errors.New("invalid tcp forward port")
		}
		return net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 4*time.Second)
	}
	if strings.HasPrefix(service, "localabstract:") {
		name := strings.TrimPrefix(service, "localabstract:")
		if name == "" {
			return nil, errors.New("empty localabstract socket name")
		}
		return net.DialTimeout("unix", "@"+name, 4*time.Second)
	}
	if strings.HasPrefix(service, "localfilesystem:") {
		p := strings.TrimPrefix(service, "localfilesystem:")
		if p == "" {
			return nil, errors.New("empty localfilesystem socket path")
		}
		return net.DialTimeout("unix", p, 4*time.Second)
	}
	if strings.HasPrefix(service, "localreserved:") {
		name := strings.TrimPrefix(service, "localreserved:")
		if name == "" {
			return nil, errors.New("empty localreserved socket name")
		}
		return net.DialTimeout("unix", filepath.Join("/dev/socket", name), 4*time.Second)
	}
	return nil, fmt.Errorf("unsupported forward target: %s", service)
}

func runSocketBridgeSession(
	s *adbStream,
	target net.Conn,
	maxWrite uint32,
	sendWRTE func(*adbStream, []byte) bool,
	sendCLSE func(*adbStream),
	connDone <-chan struct{},
) {
	defer target.Close()
	defer sendCLSE(s)

	go func() {
		select {
		case <-s.closedCh:
		case <-connDone:
		}
		_ = target.Close()
	}()

	go func() {
		r := &streamChanReader{s: s, connDone: connDone}
		_, _ = io.Copy(target, r)
		if cw, ok := target.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	w := &streamPacketWriter{s: s, maxWrite: int(maxWrite), sendWRTE: sendWRTE}
	_, _ = io.Copy(w, target)
}

func writeSyncFail(w io.Writer, err error) error {
	msg := "sync error"
	if err != nil {
		msg = err.Error()
	}
	var hdr [8]byte
	copy(hdr[0:4], syncIDFAIL)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(msg)))
	if _, werr := w.Write(hdr[:]); werr != nil {
		return werr
	}
	_, werr := w.Write([]byte(msg))
	return werr
}

func writeSyncStat(w io.Writer, id string, fi os.FileInfo, err error) error {
	var resp [16]byte
	copy(resp[0:4], id)
	if err == nil && fi != nil {
		mode := uint32(syscall.S_IFREG) | uint32(fi.Mode().Perm())
		if fi.IsDir() {
			mode = uint32(syscall.S_IFDIR) | uint32(fi.Mode().Perm())
		} else if fi.Mode()&os.ModeSymlink != 0 {
			mode = uint32(syscall.S_IFLNK) | uint32(fi.Mode().Perm())
		}
		binary.LittleEndian.PutUint32(resp[4:8], mode)
		size := fi.Size()
		if size < 0 {
			size = 0
		}
		if size > 0xFFFFFFFF {
			size = 0xFFFFFFFF
		}
		binary.LittleEndian.PutUint32(resp[8:12], uint32(size))
		binary.LittleEndian.PutUint32(resp[12:16], uint32(fi.ModTime().Unix()))
	}
	_, werr := w.Write(resp[:])
	return werr
}

func handleSyncList(w io.Writer, dirPath string) error {
	entries, err := os.ReadDir(dirPath)
	if err == nil {
		for _, ent := range entries {
			fi, ierr := ent.Info()
			if ierr != nil {
				continue
			}
			name := ent.Name()
			buf := make([]byte, 20+len(name))
			copy(buf[0:4], "DENT")
			mode := uint32(syscall.S_IFREG) | uint32(fi.Mode().Perm())
			if fi.IsDir() {
				mode = uint32(syscall.S_IFDIR) | uint32(fi.Mode().Perm())
			} else if fi.Mode()&os.ModeSymlink != 0 {
				mode = uint32(syscall.S_IFLNK) | uint32(fi.Mode().Perm())
			}
			binary.LittleEndian.PutUint32(buf[4:8], mode)
			size := fi.Size()
			if size < 0 {
				size = 0
			}
			if size > 0xFFFFFFFF {
				size = 0xFFFFFFFF
			}
			binary.LittleEndian.PutUint32(buf[8:12], uint32(size))
			binary.LittleEndian.PutUint32(buf[12:16], uint32(fi.ModTime().Unix()))
			binary.LittleEndian.PutUint32(buf[16:20], uint32(len(name)))
			copy(buf[20:], name)
			if _, werr := w.Write(buf); werr != nil {
				return werr
			}
		}
	}
	var done [20]byte
	copy(done[0:4], syncIDDONE)
	_, werr := w.Write(done[:])
	return werr
}

func handleSyncRecv(w io.Writer, filePath string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return writeSyncFail(w, err)
	}
	defer f.Close()

	buf := make([]byte, 8+syncMaxChunk)
	copy(buf[0:4], syncIDDATA)
	for {
		n, rerr := f.Read(buf[8:])
		if n > 0 {
			binary.LittleEndian.PutUint32(buf[4:8], uint32(n))
			if _, werr := w.Write(buf[:8+n]); werr != nil {
				return werr
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return writeSyncFail(w, rerr)
		}
	}
	var done [8]byte
	copy(done[0:4], syncIDDONE)
	_, werr := w.Write(done[:])
	return werr
}

func handleSyncSend(r io.Reader, w io.Writer, spec string) error {
	filePath := spec
	fileMode := os.FileMode(0644)
	if idx := strings.LastIndexByte(spec, ','); idx > 0 {
		if m, err := strconv.ParseUint(spec[idx+1:], 10, 32); err == nil {
			filePath = spec[:idx]
			fileMode = os.FileMode(m&0777) | 0600
		}
	}

	if err := os.MkdirAll(filepath.Dir(filePath), 0755); err != nil {
		return writeSyncFail(w, err)
	}
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fileMode)
	if err != nil {
		return writeSyncFail(w, err)
	}

	var mtime int64
	var writeErr error
	var hdr [8]byte
	chunkBuf := make([]byte, syncMaxChunk)

	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			_ = f.Close()
			return err
		}
		subID := string(hdr[0:4])
		arg := binary.LittleEndian.Uint32(hdr[4:8])
		switch subID {
		case syncIDDATA:
			rem := int(arg)
			for rem > 0 {
				step := rem
				if step > len(chunkBuf) {
					step = len(chunkBuf)
				}
				if _, err := io.ReadFull(r, chunkBuf[:step]); err != nil {
					_ = f.Close()
					return err
				}
				if writeErr == nil {
					if _, werr := f.Write(chunkBuf[:step]); werr != nil {
						writeErr = werr
					}
				}
				rem -= step
			}
		case syncIDDONE:
			mtime = int64(arg)
			cerr := f.Close()
			if writeErr != nil {
				return writeSyncFail(w, writeErr)
			}
			if cerr != nil {
				return writeSyncFail(w, cerr)
			}
			_ = os.Chmod(filePath, fileMode)
			if mtime > 0 {
				ts := time.Unix(mtime, 0)
				_ = os.Chtimes(filePath, ts, ts)
			}
			var okay [8]byte
			copy(okay[0:4], syncIDOKAY)
			_, werr := w.Write(okay[:])
			return werr
		case syncIDFAIL:
			errBytes := make([]byte, int(arg))
			_, _ = io.ReadFull(r, errBytes)
			_ = f.Close()
			return nil
		default:
			_ = f.Close()
			return writeSyncFail(w, fmt.Errorf("unexpected sync SEND subcommand: %s", subID))
		}
	}
}

func runSyncSession(
	s *adbStream,
	maxWrite uint32,
	sendWRTE func(*adbStream, []byte) bool,
	sendCLSE func(*adbStream),
	connDone <-chan struct{},
) {
	defer sendCLSE(s)
	r := &streamChanReader{s: s, connDone: connDone}
	w := &streamPacketWriter{s: s, maxWrite: int(maxWrite), sendWRTE: sendWRTE}

	var hdr [8]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		id := string(hdr[0:4])
		pathLen := binary.LittleEndian.Uint32(hdr[4:8])
		if id == syncIDQUIT {
			return
		}
		if pathLen > 8192 {
			_ = writeSyncFail(w, errors.New("sync path too long"))
			return
		}
		pathBuf := make([]byte, int(pathLen))
		if pathLen > 0 {
			if _, err := io.ReadFull(r, pathBuf); err != nil {
				return
			}
		}
		pathStr := string(pathBuf)

		var err error
		switch id {
		case syncIDSTAT:
			fi, serr := os.Lstat(pathStr)
			err = writeSyncStat(w, syncIDSTAT, fi, serr)
		case syncIDLSTA:
			fi, serr := os.Lstat(pathStr)
			err = writeSyncStat(w, syncIDLSTA, fi, serr)
		case syncIDLIST:
			err = handleSyncList(w, pathStr)
		case syncIDRECV:
			err = handleSyncRecv(w, pathStr)
		case syncIDSEND:
			err = handleSyncSend(r, w, pathStr)
		default:
			err = writeSyncFail(w, fmt.Errorf("unsupported sync command: %s", id))
		}
		if err != nil {
			return
		}
	}
}
