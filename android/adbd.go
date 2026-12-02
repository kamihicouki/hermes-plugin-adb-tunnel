package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	adbVersion          uint32 = 0x01000001
	adbMaxPayload       uint32 = 256 * 1024
	adbMinPayload       uint32 = 4096
	adbMaxInboundPacket uint32 = 1024 * 1024

	cmdSYNC uint32 = 0x434e5953
	cmdCNXN uint32 = 0x4e584e43
	cmdOPEN uint32 = 0x4e45504f
	cmdOKAY uint32 = 0x59414b4f
	cmdCLSE uint32 = 0x45534c43
	cmdWRTE uint32 = 0x45545257
	cmdAUTH uint32 = 0x48545541

	adbAuthToken        uint32 = 1
	adbAuthSignature    uint32 = 2
	adbAuthRSAPublicKey uint32 = 3

	shellV2Stdin            byte = 0
	shellV2Stdout           byte = 1
	shellV2Stderr           byte = 2
	shellV2Exit             byte = 3
	shellV2CloseStdin       byte = 4
	shellV2WindowSizeChange byte = 5

	shizukuMagicConnect = "HMSHZ1\x00\x00"
	shizukuMagicPing    = "HMPING\x00\x00"
)

type runningCmd interface {
	WriteStdin(p []byte) (int, error)
	CloseStdin() error
	Stdout() io.Reader
	Stderr() io.Reader
	Wait() (int, error)
	Kill()
}

type commandRunner func(ctx context.Context, cmdStr string, usePTY bool, rawPTY bool) (runningCmd, error)

type adbPacket struct {
	cmd  uint32
	arg0 uint32
	arg1 uint32
	data []byte
}

func checksumBytes(data []byte) uint32 {
	var sum uint32
	for _, b := range data {
		sum += uint32(b)
	}
	return sum
}

func writeADBPacket(w io.Writer, pkt adbPacket) error {
	var hdr [24]byte
	binary.LittleEndian.PutUint32(hdr[0:4], pkt.cmd)
	binary.LittleEndian.PutUint32(hdr[4:8], pkt.arg0)
	binary.LittleEndian.PutUint32(hdr[8:12], pkt.arg1)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(pkt.data)))
	binary.LittleEndian.PutUint32(hdr[16:20], checksumBytes(pkt.data))
	binary.LittleEndian.PutUint32(hdr[20:24], ^pkt.cmd)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(pkt.data) > 0 {
		if _, err := w.Write(pkt.data); err != nil {
			return err
		}
	}
	return nil
}

func readADBPacket(r io.Reader, allowSkipChecksum bool) (adbPacket, error) {
	var hdr [24]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return adbPacket{}, err
	}
	cmd := binary.LittleEndian.Uint32(hdr[0:4])
	arg0 := binary.LittleEndian.Uint32(hdr[4:8])
	arg1 := binary.LittleEndian.Uint32(hdr[8:12])
	length := binary.LittleEndian.Uint32(hdr[12:16])
	check := binary.LittleEndian.Uint32(hdr[16:20])
	magic := binary.LittleEndian.Uint32(hdr[20:24])
	if magic != ^cmd {
		return adbPacket{}, errors.New("invalid ADB packet magic")
	}
	if length > adbMaxInboundPacket {
		return adbPacket{}, errors.New("ADB packet too large")
	}
	var data []byte
	if length > 0 {
		data = make([]byte, length)
		if _, err := io.ReadFull(r, data); err != nil {
			return adbPacket{}, err
		}
	}
	if !(allowSkipChecksum && check == 0) && check != checksumBytes(data) {
		return adbPacket{}, errors.New("ADB packet checksum mismatch")
	}
	return adbPacket{cmd: cmd, arg0: arg0, arg1: arg1, data: data}, nil
}

func parseAndroidRSAPublicKey(text string) (*rsa.PublicKey, error) {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return nil, errors.New("empty ADB public key")
	}
	raw, err := base64.StdEncoding.DecodeString(fields[0])
	if err != nil {
		return nil, errors.New("invalid ADB public key encoding")
	}
	if len(raw) != 524 {
		return nil, errors.New("unexpected ADB public key length")
	}
	words := binary.LittleEndian.Uint32(raw[0:4])
	if words != 64 {
		return nil, errors.New("unsupported ADB RSA modulus width")
	}
	modLE := raw[8 : 8+256]
	modBE := make([]byte, 256)
	for i := 0; i < 256; i++ {
		modBE[i] = modLE[255-i]
	}
	n := new(big.Int).SetBytes(modBE)
	if n.BitLen() != 2048 {
		return nil, errors.New("invalid ADB RSA modulus")
	}
	exp := binary.LittleEndian.Uint32(raw[520:524])
	if exp < 3 || exp%2 == 0 {
		return nil, errors.New("invalid ADB RSA exponent")
	}
	return &rsa.PublicKey{N: n, E: int(exp)}, nil
}

func getPropSafe(key, fallback string) string {
	out, err := exec.Command("/system/bin/getprop", key).Output()
	if err != nil {
		return fallback
	}
	val := strings.TrimSpace(string(out))
	if val == "" {
		return fallback
	}
	return strings.ReplaceAll(val, ";", "_")
}

func buildDynamicDeviceBanner() []byte {
	name := getPropSafe("ro.product.name", "android")
	model := getPropSafe("ro.product.model", "Android")
	device := getPropSafe("ro.product.device", "generic")
	return []byte(fmt.Sprintf("device::ro.product.name=%s;ro.product.model=%s;ro.product.device=%s;features=shell_v2", name, model, device))
}

type streamInput struct {
	data  []byte
	close bool
}

type adbStream struct {
	localID  uint32
	remoteID uint32
	okayCh   chan struct{}
	closedCh chan struct{}
	inCh     chan streamInput
	sendMu   sync.Mutex
	once     sync.Once
	cancel   context.CancelFunc
}

func (s *adbStream) markClosed() {
	s.once.Do(func() {
		close(s.closedCh)
		if s.cancel != nil {
			s.cancel()
		}
	})
}

func (s *adbStream) signalOkay() {
	select {
	case s.okayCh <- struct{}{}:
	default:
	}
}

func parseServiceSpec(service string) (kind string, usePTY bool, rawPTY bool, cmdStr string, ok bool) {
	if strings.HasPrefix(service, "shell,v2") {
		meta, rest, hasColon := strings.Cut(service, ":")
		if !hasColon {
			return "", false, false, "", false
		}
		parts := strings.Split(meta, ",")
		if len(parts) < 2 || parts[0] != "shell" || parts[1] != "v2" {
			return "", false, false, "", false
		}
		usePTY = true
		for _, tok := range parts[2:] {
			if tok == "raw" {
				usePTY = false
				break
			}
		}
		return "shell_v2", usePTY, false, rest, true
	}
	if strings.HasPrefix(service, "exec:") {
		return "exec", true, true, strings.TrimPrefix(service, "exec:"), true
	}
	if strings.HasPrefix(service, "shell:") {
		return "shell_v1", true, false, strings.TrimPrefix(service, "shell:"), true
	}
	return "", false, false, "", false
}

func encodeShellV2Frame(id byte, payload []byte) []byte {
	frame := make([]byte, 5+len(payload))
	frame[0] = id
	binary.LittleEndian.PutUint32(frame[1:5], uint32(len(payload)))
	copy(frame[5:], payload)
	return frame
}

func serveADBConn(conn net.Conn, allowedKey *rsa.PublicKey, runner commandRunner) {
	defer conn.Close()
	if allowedKey == nil {
		return
	}
	if runner == nil {
		runner = startLocalCommand
	}

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	cnxn, err := readADBPacket(conn, true)
	if err != nil || cnxn.cmd != cmdCNXN {
		return
	}
	clientMaxPayload := cnxn.arg1
	if clientMaxPayload < adbMinPayload {
		return
	}
	maxWrite := adbMaxPayload
	if clientMaxPayload < maxWrite {
		maxWrite = clientMaxPayload
	}
	skipChecksum := cnxn.arg0 >= adbVersion

	var token [20]byte
	if _, err := rand.Read(token[:]); err != nil {
		return
	}
	if err := writeADBPacket(conn, adbPacket{cmd: cmdAUTH, arg0: adbAuthToken, arg1: 0, data: token[:]}); err != nil {
		return
	}

	authenticated := false
	for attempt := 0; attempt < 4; attempt++ {
		pkt, err := readADBPacket(conn, skipChecksum)
		if err != nil || pkt.cmd != cmdAUTH {
			return
		}
		switch pkt.arg0 {
		case adbAuthSignature:
			if rsa.VerifyPKCS1v15(allowedKey, crypto.SHA1, token[:], pkt.data) == nil {
				authenticated = true
			} else if attempt < 3 {
				if err := writeADBPacket(conn, adbPacket{cmd: cmdAUTH, arg0: adbAuthToken, arg1: 0, data: token[:]}); err != nil {
					return
				}
			}
		case adbAuthRSAPublicKey:
			return
		default:
			return
		}
		if authenticated {
			break
		}
	}
	if !authenticated {
		return
	}

	_ = conn.SetDeadline(time.Time{})
	banner := buildDynamicDeviceBanner()
	if err := writeADBPacket(conn, adbPacket{cmd: cmdCNXN, arg0: adbVersion, arg1: adbMaxPayload, data: banner}); err != nil {
		return
	}

	connDone := make(chan struct{})
	var closeConnOnce sync.Once
	shutdownConn := func() {
		closeConnOnce.Do(func() {
			close(connDone)
			_ = conn.Close()
		})
	}

	writeCh := make(chan adbPacket, 64)
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		for {
			select {
			case <-connDone:
				return
			case pkt := <-writeCh:
				if err := writeADBPacket(conn, pkt); err != nil {
					shutdownConn()
					return
				}
			}
		}
	}()

	enqueue := func(pkt adbPacket) bool {
		select {
		case <-connDone:
			return false
		case writeCh <- pkt:
			return true
		}
	}

	var streamsMu sync.Mutex
	streams := make(map[uint32]*adbStream)
	var nextLocalID atomic.Uint32

	removeStream := func(s *adbStream) {
		streamsMu.Lock()
		if cur, ok := streams[s.localID]; ok && cur == s {
			delete(streams, s.localID)
		}
		streamsMu.Unlock()
		s.markClosed()
	}

	sendStreamWRTE := func(s *adbStream, payload []byte) bool {
		s.sendMu.Lock()
		defer s.sendMu.Unlock()
		select {
		case <-s.closedCh:
			return false
		case <-connDone:
			return false
		default:
		}
		if !enqueue(adbPacket{cmd: cmdWRTE, arg0: s.localID, arg1: s.remoteID, data: payload}) {
			return false
		}
		select {
		case <-s.okayCh:
			return true
		case <-s.closedCh:
			return false
		case <-connDone:
			return false
		}
	}

	sendStreamCLSE := func(s *adbStream) {
		removeStream(s)
		_ = enqueue(adbPacket{cmd: cmdCLSE, arg0: s.localID, arg1: s.remoteID})
	}

	defer func() {
		shutdownConn()
		streamsMu.Lock()
		active := make([]*adbStream, 0, len(streams))
		for _, s := range streams {
			active = append(active, s)
		}
		streams = map[uint32]*adbStream{}
		streamsMu.Unlock()
		for _, s := range active {
			s.markClosed()
		}
		writerWG.Wait()
	}()

	for {
		pkt, err := readADBPacket(conn, skipChecksum)
		if err != nil {
			return
		}
		switch pkt.cmd {
		case cmdSYNC:
		case cmdOPEN:
			remoteID := pkt.arg0
			if remoteID == 0 {
				continue
			}
			service := strings.TrimRight(string(pkt.data), "\x00")
			kind, usePTY, rawPTY, cmdStr, ok := parseServiceSpec(service)
			if !ok {
				_ = enqueue(adbPacket{cmd: cmdCLSE, arg0: 0, arg1: remoteID})
				continue
			}
			ctx, cancel := context.WithCancel(context.Background())
			proc, err := runner(ctx, cmdStr, usePTY, rawPTY)
			if err != nil {
				cancel()
				_ = enqueue(adbPacket{cmd: cmdCLSE, arg0: 0, arg1: remoteID})
				continue
			}
			localID := nextLocalID.Add(1)
			if localID == 0 {
				localID = nextLocalID.Add(1)
			}
			s := &adbStream{
				localID:  localID,
				remoteID: remoteID,
				okayCh:   make(chan struct{}, 1),
				closedCh: make(chan struct{}),
				inCh:     make(chan streamInput, 32),
				cancel:   cancel,
			}
			streamsMu.Lock()
			streams[localID] = s
			streamsMu.Unlock()

			if !enqueue(adbPacket{cmd: cmdOKAY, arg0: localID, arg1: remoteID}) {
				proc.Kill()
				_, _ = proc.Wait()
				removeStream(s)
				continue
			}
			go runStreamSession(ctx, s, kind, maxWrite, proc, sendStreamWRTE, sendStreamCLSE, connDone)

		case cmdOKAY:
			localID := pkt.arg1
			streamsMu.Lock()
			s := streams[localID]
			streamsMu.Unlock()
			if s != nil {
				s.signalOkay()
			}

		case cmdWRTE:
			localID := pkt.arg1
			streamsMu.Lock()
			s := streams[localID]
			streamsMu.Unlock()
			if s == nil {
				continue
			}
			dataCopy := make([]byte, len(pkt.data))
			copy(dataCopy, pkt.data)
			select {
			case s.inCh <- streamInput{data: dataCopy}:
			case <-s.closedCh:
			case <-connDone:
			}
			_ = enqueue(adbPacket{cmd: cmdOKAY, arg0: s.localID, arg1: s.remoteID})

		case cmdCLSE:
			localID := pkt.arg1
			streamsMu.Lock()
			s := streams[localID]
			streamsMu.Unlock()
			if s != nil {
				sendStreamCLSE(s)
			}
		}
	}
}

func runStreamSession(
	ctx context.Context,
	s *adbStream,
	kind string,
	maxWrite uint32,
	proc runningCmd,
	sendWRTE func(*adbStream, []byte) bool,
	sendCLSE func(*adbStream),
	connDone <-chan struct{},
) {
	defer proc.Kill()

	go func() {
		select {
		case <-s.closedCh:
		case <-connDone:
		case <-ctx.Done():
		}
		proc.Kill()
	}()

	go func() {
		var buf bytes.Buffer
		for {
			select {
			case <-s.closedCh:
				return
			case <-connDone:
				return
			case item := <-s.inCh:
				if item.close {
					_ = proc.CloseStdin()
					return
				}
				if kind != "shell_v2" {
					if len(item.data) > 0 {
						_, _ = proc.WriteStdin(item.data)
					}
					continue
				}
				buf.Write(item.data)
				for buf.Len() >= 5 {
					raw := buf.Bytes()
					pktID := raw[0]
					pktLen := binary.LittleEndian.Uint32(raw[1:5])
					if pktLen > adbMaxInboundPacket {
						_ = proc.CloseStdin()
						return
					}
					if buf.Len() < 5+int(pktLen) {
						break
					}
					buf.Next(5)
					payload := make([]byte, pktLen)
					_, _ = buf.Read(payload)
					switch pktID {
					case shellV2Stdin:
						if len(payload) > 0 {
							_, _ = proc.WriteStdin(payload)
						}
					case shellV2CloseStdin:
						_ = proc.CloseStdin()
					case shellV2WindowSizeChange:
					}
				}
			}
		}
	}()

	var outputWG sync.WaitGroup
	readSize := int(maxWrite)
	if kind == "shell_v2" {
		readSize = int(maxWrite) - 5
	}
	if readSize > 32*1024 {
		readSize = 32 * 1024
	}
	if readSize < 1 {
		readSize = 1
	}

	pump := func(r io.Reader, frameID byte) {
		defer outputWG.Done()
		if r == nil {
			return
		}
		buf := make([]byte, readSize)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				pktData := chunk
				if kind == "shell_v2" {
					pktData = encodeShellV2Frame(frameID, chunk)
				}
				if !sendWRTE(s, pktData) {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}

	if proc.Stdout() != nil {
		outputWG.Add(1)
		go pump(proc.Stdout(), shellV2Stdout)
	}
	if proc.Stderr() != nil {
		outputWG.Add(1)
		go pump(proc.Stderr(), shellV2Stderr)
	}

	outputWG.Wait()
	exitCode, _ := proc.Wait()
	if kind == "shell_v2" {
		_ = sendWRTE(s, encodeShellV2Frame(shellV2Exit, []byte{byte(exitCode & 0xff)}))
	}
	sendCLSE(s)
}

func decodeBridgeTokenHex(text string) ([]byte, error) {
	trimmed := strings.TrimSpace(text)
	if len(trimmed) != 64 {
		return nil, errors.New("invalid bridge token length")
	}
	raw, err := hex.DecodeString(trimmed)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("invalid bridge token hex")
	}
	return raw, nil
}

func pingShizukuBridge(address string, token []byte) bool {
	if len(token) != 32 {
		return false
	}
	conn, err := net.DialTimeout("tcp", address, 800*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(800 * time.Millisecond))
	var req [40]byte
	copy(req[:8], shizukuMagicPing)
	copy(req[8:40], token)
	if _, err := conn.Write(req[:]); err != nil {
		return false
	}
	var resp [4]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return false
	}
	return string(resp[:]) == "PONG"
}

func runShizukuADBD() {
	reader := bufio.NewReader(os.Stdin)
	tokenLine, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		log.Fatal("bridge token unreadable")
	}
	token, err := decodeBridgeTokenHex(tokenLine)
	if err != nil {
		log.Fatal(err)
	}
	pubLine, err := reader.ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || strings.TrimSpace(pubLine) == "") {
		log.Fatal("host adb public key unreadable")
	}
	allowedKey, err := parseAndroidRSAPublicKey(pubLine)
	if err != nil {
		log.Fatal(err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port < 1024 || tcpAddr.Port > 65535 || tcpAddr.Port == 5555 {
		log.Fatal("unexpected shizuku ADB listener port")
	}
	fmt.Printf("PORT %d\n", tcpAddr.Port)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go handleBridgeClient(conn, token, allowedKey)
	}
}

func handleBridgeClient(conn net.Conn, token []byte, allowedKey *rsa.PublicKey) {
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr [40]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		_ = conn.Close()
		return
	}
	if subtle.ConstantTimeCompare(hdr[8:40], token) != 1 {
		_ = conn.Close()
		return
	}
	magic := string(hdr[:8])
	switch magic {
	case shizukuMagicPing:
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte("PONG"))
		_ = conn.Close()
	case shizukuMagicConnect:
		_ = conn.SetReadDeadline(time.Time{})
		serveADBConn(conn, allowedKey, startLocalCommand)
	default:
		_ = conn.Close()
	}
}
