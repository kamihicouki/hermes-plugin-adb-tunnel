// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID          = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxFrameBytes = 2 * 1024 * 1024

	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA
)

func isWebSocketEndpoint(endpoint string) bool {
	lower := strings.ToLower(strings.TrimSpace(endpoint))
	return strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://")
}

// dialTunnelEndpoint connects to either a raw TCP host:port or a ws(s):// WebSocket URL.
func dialTunnelEndpoint(endpoint string, headers map[string]string, timeout time.Duration) (net.Conn, string, error) {
	trimmed := strings.TrimSpace(endpoint)
	if !isWebSocketEndpoint(trimmed) {
		c, err := net.DialTimeout("tcp", trimmed, timeout)
		return c, trimmed, err
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, "", errors.New("invalid WebSocket endpoint URL")
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	if host == "" {
		return nil, "", errors.New("WebSocket endpoint missing hostname")
	}
	port := u.Port()
	if port == "" {
		if scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	dialAddr := net.JoinHostPort(host, port)
	rawConn, err := net.DialTimeout("tcp", dialAddr, timeout)
	if err != nil {
		return nil, "", err
	}
	if tcp, ok := rawConn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
		_ = tcp.SetKeepAlive(true)
	}

	var netConn net.Conn = rawConn
	if scheme == "wss" {
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		})
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
		if err := tlsConn.Handshake(); err != nil {
			_ = rawConn.Close()
			return nil, "", fmt.Errorf("wss tls handshake failed: %w", err)
		}
		netConn = tlsConn
	}

	_ = netConn.SetDeadline(time.Now().Add(timeout))
	wsConn, err := upgradeClientWebSocket(netConn, u, headers)
	if err != nil {
		_ = netConn.Close()
		return nil, "", err
	}
	_ = netConn.SetDeadline(time.Time{})
	return wsConn, dialAddr, nil
}

func upgradeClientWebSocket(conn net.Conn, u *url.URL, extraHeaders map[string]string) (*wsClientConn, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(nonce[:])

	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", reqURI)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	reqBuf.WriteString("User-Agent: HermesAdbTunnel/0.2\r\n")

	if len(extraHeaders) > 0 {
		keys := make([]string, 0, len(extraHeaders))
		for k := range extraHeaders {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := strings.TrimSpace(extraHeaders[k])
			if val == "" || strings.ContainsAny(k, "\r\n:") || strings.ContainsAny(val, "\r\n") {
				continue
			}
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, val)
		}
	}
	reqBuf.WriteString("\r\n")

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 32*1024)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("websocket upgrade read failed: %w", err)
	}
	statusLine = strings.TrimRight(statusLine, "\r\n")
	parts := strings.SplitN(statusLine, " ", 3)
	if len(parts) < 2 || parts[1] != "101" {
		return nil, fmt.Errorf("unexpected websocket upgrade status: %s", statusLine)
	}

	respHeaders := make(map[string]string)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			respHeaders[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}

	expectedSum := sha1.Sum([]byte(wsKey + wsGUID))
	expectedAccept := base64.StdEncoding.EncodeToString(expectedSum[:])
	if respHeaders["sec-websocket-accept"] != expectedAccept {
		return nil, errors.New("invalid Sec-WebSocket-Accept header")
	}

	return &wsClientConn{
		conn: conn,
		br:   br,
	}, nil
}

type wsClientConn struct {
	conn      net.Conn
	br        *bufio.Reader
	readMu    sync.Mutex
	writeMu   sync.Mutex
	readBuf   bytes.Buffer
	fragBuf   bytes.Buffer
	inFrag    bool
	closeOnce sync.Once
}

func (w *wsClientConn) Read(p []byte) (int, error) {
	w.readMu.Lock()
	defer w.readMu.Unlock()

	for w.readBuf.Len() == 0 {
		if err := w.readNextFrameLocked(); err != nil {
			return 0, err
		}
	}
	return w.readBuf.Read(p)
}

func (w *wsClientConn) readNextFrameLocked() error {
	var hdr [2]byte
	if _, err := io.ReadFull(w.br, hdr[:]); err != nil {
		return err
	}
	fin := (hdr[0] & 0x80) != 0
	opcode := hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7F)

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(w.br, ext[:]); err != nil {
			return err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(w.br, ext[:]); err != nil {
			return err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}

	if length > wsMaxFrameBytes {
		return fmt.Errorf("websocket frame too large (%d bytes)", length)
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(w.br, maskKey[:]); err != nil {
			return err
		}
	}

	payload := make([]byte, int(length))
	if length > 0 {
		if _, err := io.ReadFull(w.br, payload); err != nil {
			return err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i&3]
			}
		}
	}

	switch opcode {
	case wsOpPing:
		_ = w.writeFrame(wsOpPong, payload)
		return nil
	case wsOpPong:
		return nil
	case wsOpClose:
		_ = w.writeFrame(wsOpClose, nil)
		return io.EOF
	case wsOpBinary, wsOpText:
		if fin && !w.inFrag {
			w.readBuf.Write(payload)
			return nil
		}
		w.inFrag = true
		w.fragBuf.Write(payload)
		if w.fragBuf.Len() > wsMaxFrameBytes {
			return errors.New("fragmented websocket message too large")
		}
		if fin {
			w.readBuf.Write(w.fragBuf.Bytes())
			w.fragBuf.Reset()
			w.inFrag = false
		}
		return nil
	case wsOpContinuation:
		if !w.inFrag {
			return errors.New("unexpected websocket continuation frame")
		}
		w.fragBuf.Write(payload)
		if w.fragBuf.Len() > wsMaxFrameBytes {
			return errors.New("fragmented websocket message too large")
		}
		if fin {
			w.readBuf.Write(w.fragBuf.Bytes())
			w.fragBuf.Reset()
			w.inFrag = false
		}
		return nil
	default:
		return fmt.Errorf("unsupported websocket opcode: %d", opcode)
	}
}

func (w *wsClientConn) writeFrame(opcode byte, payload []byte) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()

	var maskKey [4]byte
	if _, err := rand.Read(maskKey[:]); err != nil {
		return err
	}

	n := len(payload)
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|(opcode&0x0F))
	if n < 126 {
		hdr = append(hdr, 0x80|byte(n))
	} else if n < 65536 {
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	} else {
		hdr = append(hdr, 0x80|127,
			0, 0, 0, 0,
			byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	hdr = append(hdr, maskKey[:]...)

	frame := make([]byte, len(hdr)+n)
	copy(frame, hdr)
	for i := 0; i < n; i++ {
		frame[len(hdr)+i] = payload[i] ^ maskKey[i&3]
	}
	_, err := w.conn.Write(frame)
	return err
}

func (w *wsClientConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 65536 {
			chunk = p[:65536]
		}
		if err := w.writeFrame(wsOpBinary, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (w *wsClientConn) CloseWrite() error {
	return w.writeFrame(wsOpClose, nil)
}

func (w *wsClientConn) Close() error {
	var err error
	w.closeOnce.Do(func() {
		_ = w.writeFrame(wsOpClose, nil)
		err = w.conn.Close()
	})
	return err
}

func (w *wsClientConn) LocalAddr() net.Addr                { return w.conn.LocalAddr() }
func (w *wsClientConn) RemoteAddr() net.Addr               { return w.conn.RemoteAddr() }
func (w *wsClientConn) SetDeadline(t time.Time) error      { return w.conn.SetDeadline(t) }
func (w *wsClientConn) SetReadDeadline(t time.Time) error  { return w.conn.SetReadDeadline(t) }
func (w *wsClientConn) SetWriteDeadline(t time.Time) error { return w.conn.SetWriteDeadline(t) }
