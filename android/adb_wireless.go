// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

// Shizuku-free Android 11+ Wireless Debugging pairing (SPAKE2 + TLS 1.3) & A_STLS ADB bootstrapper.
package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	cmdSTLS        uint32 = 0x534c5453 // "STLS" in little-endian
	adbStlsVersion uint32 = 0x01000000

	adbTlsExporterLabel = "adb-label\x00" // 10 bytes including trailing NUL per AOSP tls_connection.cpp

	pairingPacketVersion      byte = 1
	pairingPacketTypeSpakeMsg byte = 0
	pairingPacketTypePeerInfo byte = 1
	adbPeerInfoSize                = 8192
	adbPeerInfoTypeRSAPubKey  byte = 0
)

var validPkgNameRe = regexp.MustCompile(`^[a-zA-Z0-9._]{3,128}$`)

type wirelessIdentity struct {
	privKey    *rsa.PrivateKey
	tlsCert    tls.Certificate
	adbPubLine string
}

func encodeAndroidRSAPublicKey(pub *rsa.PublicKey, comment string) (string, error) {
	if pub == nil || pub.N == nil || pub.N.BitLen() != 2048 {
		return "", errors.New("expected 2048-bit RSA public key")
	}
	var raw [524]byte
	binary.LittleEndian.PutUint32(raw[0:4], 64) // RSANUMWORDS = 64

	// n0inv = - (N mod 2^32)^(-1) mod 2^32
	two32 := new(big.Int).Lsh(big.NewInt(1), 32)
	n0 := new(big.Int).Mod(pub.N, two32)
	inv := new(big.Int).ModInverse(n0, two32)
	if inv == nil {
		return "", errors.New("RSA modulus is even")
	}
	n0inv := new(big.Int).Sub(two32, inv)
	n0inv.Mod(n0inv, two32)
	binary.LittleEndian.PutUint32(raw[4:8], uint32(n0inv.Uint64()))

	// 256-byte little-endian modulus N
	fillBytesLE(raw[8:264], pub.N)

	// 256-byte little-endian rr = (2^2048)^2 mod N = 2^4096 mod N
	r2 := new(big.Int).Lsh(big.NewInt(1), 4096)
	r2.Mod(r2, pub.N)
	fillBytesLE(raw[264:520], r2)

	binary.LittleEndian.PutUint32(raw[520:524], uint32(pub.E))

	b64 := base64.StdEncoding.EncodeToString(raw[:])
	if strings.TrimSpace(comment) == "" {
		comment = "hermes@android"
	}
	return b64 + " " + strings.TrimSpace(comment), nil
}

func loadOrCreateWirelessIdentity(pemPath string) (*wirelessIdentity, error) {
	if data, err := os.ReadFile(pemPath); err == nil {
		var keyDER, certDER []byte
		rest := data
		for {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			switch blk.Type {
			case "PRIVATE KEY", "RSA PRIVATE KEY":
				keyDER = blk.Bytes
			case "CERTIFICATE":
				certDER = blk.Bytes
			}
		}
		if len(keyDER) > 0 && len(certDER) > 0 {
			privAny, err := x509.ParsePKCS8PrivateKey(keyDER)
			if err != nil {
				privAny, err = x509.ParsePKCS1PrivateKey(keyDER)
			}
			if err == nil {
				if rsaKey, ok := privAny.(*rsa.PrivateKey); ok {
					pubLine, err := encodeAndroidRSAPublicKey(&rsaKey.PublicKey, "hermes@android")
					if err == nil {
						return &wirelessIdentity{
							privKey: rsaKey,
							tlsCert: tls.Certificate{
								Certificate: [][]byte{certDER},
								PrivateKey:  rsaKey,
							},
							adbPubLine: pubLine,
						}, nil
					}
				}
			}
		}
	}

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serialMax := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialMax)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Country:      []string{"US"},
			Organization: []string{"Android"},
			CommonName:   "Adb",
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &privKey.PublicKey, privKey)
	if err != nil {
		return nil, err
	}
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, err
	}

	var pemBuf bytes.Buffer
	_ = pem.Encode(&pemBuf, &pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER})
	_ = pem.Encode(&pemBuf, &pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if pemPath != "" {
		if err := writeFileAtomic0600(pemPath, pemBuf.Bytes()); err != nil {
			return nil, err
		}
	}

	pubLine, err := encodeAndroidRSAPublicKey(&privKey.PublicKey, "hermes@android")
	if err != nil {
		return nil, err
	}
	return &wirelessIdentity{
		privKey: privKey,
		tlsCert: tls.Certificate{
			Certificate: [][]byte{certDER},
			PrivateKey:  privKey,
		},
		adbPubLine: pubLine,
	}, nil
}

func writePairingPacket(w io.Writer, pktType byte, payload []byte) error {
	var hdr [6]byte
	hdr[0] = pairingPacketVersion
	hdr[1] = pktType
	binary.BigEndian.PutUint32(hdr[2:6], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func readPairingPacket(r io.Reader) (byte, []byte, error) {
	var hdr [6]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	if hdr[0] != pairingPacketVersion {
		return 0, nil, fmt.Errorf("unsupported pairing packet version: %d", hdr[0])
	}
	pktType := hdr[1]
	size := binary.BigEndian.Uint32(hdr[2:6])
	if size == 0 || size > 65536 {
		return 0, nil, fmt.Errorf("invalid pairing payload size: %d", size)
	}
	payload := make([]byte, int(size))
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return pktType, payload, nil
}

// runWirelessPair performs Android 11+ Wireless Debugging SPAKE2+TLS pairing against 127.0.0.1:<pair_port>.
func runWirelessPair(pairAddr, pairingCode, identityPath string) error {
	code := strings.TrimSpace(pairingCode)
	if code == "" {
		return errors.New("pairing code is empty")
	}
	ident, err := loadOrCreateWirelessIdentity(identityPath)
	if err != nil {
		return fmt.Errorf("wireless identity error: %w", err)
	}

	rawConn, err := net.DialTimeout("tcp", strings.TrimSpace(pairAddr), 8*time.Second)
	if err != nil {
		return fmt.Errorf("wireless pair dial failed: %w", err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(15 * time.Second))

	tlsConn := tls.Client(rawConn, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{ident.tlsCert},
	})
	if err := tlsConn.Handshake(); err != nil {
		return fmt.Errorf("wireless pair tls handshake failed: %w", err)
	}

	st := tlsConn.ConnectionState()
	exported, err := st.ExportKeyingMaterial(adbTlsExporterLabel, nil, 64)
	if err != nil {
		return fmt.Errorf("export keying material failed: %w", err)
	}

	pw := make([]byte, 0, len(code)+len(exported))
	pw = append(pw, []byte(code)...)
	pw = append(pw, exported...)

	spake := newSpake2Ctx(spake2RoleAlice, adbPairClientName, adbPairServerName)
	myMsg, err := spake.generateMsg(pw)
	if err != nil {
		return err
	}
	if err := writePairingPacket(tlsConn, pairingPacketTypeSpakeMsg, myMsg[:]); err != nil {
		return fmt.Errorf("write spake2 msg failed: %w", err)
	}

	pktType, theirMsg, err := readPairingPacket(tlsConn)
	if err != nil {
		return fmt.Errorf("read server spake2 msg failed: %w", err)
	}
	if pktType != pairingPacketTypeSpakeMsg {
		return fmt.Errorf("unexpected packet type during spake2: %d", pktType)
	}

	sharedKey, err := spake.processMsg(theirMsg)
	if err != nil {
		return fmt.Errorf("spake2 process failed: %w", err)
	}
	ciph, err := newAdbPairingCipher(sharedKey)
	if err != nil {
		return err
	}

	var peerInfo [adbPeerInfoSize]byte
	peerInfo[0] = adbPeerInfoTypeRSAPubKey
	copy(peerInfo[1:adbPeerInfoSize-1], []byte(ident.adbPubLine))
	encPeer := ciph.encrypt(peerInfo[:])
	if err := writePairingPacket(tlsConn, pairingPacketTypePeerInfo, encPeer); err != nil {
		return fmt.Errorf("write peer_info failed: %w", err)
	}

	srvType, srvCiphertext, err := readPairingPacket(tlsConn)
	if err != nil {
		return fmt.Errorf("read server peer_info failed (wrong pairing code?): %w", err)
	}
	if srvType != pairingPacketTypePeerInfo {
		return fmt.Errorf("unexpected packet type for server peer_info: %d", srvType)
	}
	if _, err := ciph.decrypt(srvCiphertext); err != nil {
		return fmt.Errorf("pairing code verification failed: %w", err)
	}
	return nil
}

func wirelessConnectCandidates(addr string, propLookup func(string) string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(cand string) {
		c := strings.TrimSpace(cand)
		if c == "" {
			return
		}
		if _, ok := seen[c]; ok {
			return
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	addProps := func() {
		if propLookup == nil {
			return
		}
		for _, prop := range []string{"service.adb.tls.port", "service.adb.tcp.port"} {
			val := strings.TrimSpace(propLookup(prop))
			if p, err := strconv.Atoi(val); err == nil && p > 0 && p <= 65535 {
				add(fmt.Sprintf("127.0.0.1:%d", p))
			}
		}
	}

	raw := strings.TrimSpace(addr)
	if raw == "" || raw == "auto" {
		addProps()
		return out
	}
	for _, part := range strings.Split(raw, ",") {
		tok := strings.TrimSpace(part)
		if tok == "" || tok == "auto" {
			addProps()
			continue
		}
		add(tok)
	}
	// Always include current getprop ports as secondary candidates even if a stale port was passed.
	addProps()
	return out
}

func resolveWirelessConnectAddr(addr string) (string, error) {
	cands := wirelessConnectCandidates(addr, func(prop string) string {
		return getPropSafe(prop, "")
	})
	if len(cands) > 0 {
		return cands[0], nil
	}
	return "", errors.New("active Wireless Debugging port not found (service.adb.tls.port unset)")
}

func runAdbShellCommandOverTLS(connectAddr string, ident *wirelessIdentity, shellCmd string) (string, error) {
	rawConn, err := net.DialTimeout("tcp", connectAddr, 6*time.Second)
	if err != nil {
		return "", fmt.Errorf("adb dial %s failed: %w", connectAddr, err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(15 * time.Second))

	var rw io.ReadWriter = rawConn
	if err := writeADBPacket(rw, adbPacket{
		cmd:  cmdCNXN,
		arg0: adbVersion,
		arg1: adbMaxInboundPacket,
		data: []byte("host::features=shell_v2,cmd\x00"),
	}); err != nil {
		return "", err
	}

	pkt, err := readADBPacket(rw, true)
	if err != nil {
		return "", fmt.Errorf("adb initial read failed: %w", err)
	}

	switch pkt.cmd {
	case cmdSTLS:
		if err := writeADBPacket(rw, adbPacket{
			cmd:  cmdSTLS,
			arg0: adbStlsVersion,
			arg1: 0,
		}); err != nil {
			return "", err
		}
		tlsConn := tls.Client(rawConn, &tls.Config{
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				// adbd は CA 名欄でペア設定済みの鍵の指紋を通知するため、単一の登録済み証明書を明示的に提示する。
				return &ident.tlsCert, nil
			},
		})
		if err := tlsConn.Handshake(); err != nil {
			return "", fmt.Errorf("adb A_STLS tls handshake failed: %w", err)
		}
		rw = tlsConn
		pkt, err = readADBPacket(rw, true)
		if err != nil {
			return "", fmt.Errorf("adb post-STLS read failed: %w", err)
		}
		if pkt.cmd != cmdCNXN {
			return "", fmt.Errorf("expected A_CNXN after A_STLS (not paired yet?), got 0x%x", pkt.cmd)
		}

	case cmdAUTH:
		if pkt.arg0 != adbAuthToken {
			return "", fmt.Errorf("unexpected A_AUTH arg0=%d", pkt.arg0)
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, ident.privKey, crypto.SHA1, pkt.data)
		if err != nil {
			return "", err
		}
		if err := writeADBPacket(rw, adbPacket{
			cmd:  cmdAUTH,
			arg0: adbAuthSignature,
			arg1: 0,
			data: sig,
		}); err != nil {
			return "", err
		}
		pkt, err = readADBPacket(rw, true)
		if err != nil {
			return "", err
		}
		if pkt.cmd == cmdAUTH {
			pubNull := append([]byte(ident.adbPubLine), 0)
			if err := writeADBPacket(rw, adbPacket{
				cmd:  cmdAUTH,
				arg0: adbAuthRSAPublicKey,
				arg1: 0,
				data: pubNull,
			}); err != nil {
				return "", err
			}
			pkt, err = readADBPacket(rw, true)
			if err != nil {
				return "", err
			}
		}
		if pkt.cmd != cmdCNXN {
			return "", fmt.Errorf("adb auth rejected (got 0x%x)", pkt.cmd)
		}

	case cmdCNXN:
		// Unauthenticated loopback adbd
	default:
		return "", fmt.Errorf("unexpected adb handshake packet: 0x%x", pkt.cmd)
	}

	const localID uint32 = 1
	openData := append([]byte("shell:"+shellCmd), 0)
	if err := writeADBPacket(rw, adbPacket{
		cmd:  cmdOPEN,
		arg0: localID,
		arg1: 0,
		data: openData,
	}); err != nil {
		return "", err
	}

	var out bytes.Buffer
	var remoteID uint32
	for {
		spkt, err := readADBPacket(rw, true)
		if err != nil {
			if out.Len() > 0 {
				break
			}
			return "", err
		}
		switch spkt.cmd {
		case cmdOKAY:
			if remoteID == 0 {
				remoteID = spkt.arg0
			}
		case cmdWRTE:
			if remoteID == 0 {
				remoteID = spkt.arg0
			}
			_, _ = out.Write(spkt.data)
			_ = writeADBPacket(rw, adbPacket{
				cmd:  cmdOKAY,
				arg0: localID,
				arg1: remoteID,
			})
		case cmdCLSE:
			_ = writeADBPacket(rw, adbPacket{
				cmd:  cmdCLSE,
				arg0: localID,
				arg1: remoteID,
			})
			return out.String(), nil
		}
	}
	return out.String(), nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func parsePortFromAddr(addr string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}

func isWirelessCertRejectedError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unknown certificate") ||
		strings.Contains(msg, "bad certificate") ||
		strings.Contains(msg, "certificate required") ||
		strings.Contains(msg, "not paired yet")
}

func wirelessPairingRequiredError(cause error) error {
	return fmt.Errorf(
		"WIRELESS_PAIRING_REQUIRED: Wireless Debugging rejected this app's certificate (%v). Run Step 2 'Pair Wireless Debugging (Notification)' with the 6-digit pairing code first",
		cause,
	)
}

func probeLoopbackAdbTlsPort(connectAddr string, ident *wirelessIdentity) (matched bool, certRejected bool) {
	rawConn, err := net.DialTimeout("tcp4", connectAddr, 150*time.Millisecond)
	if err != nil {
		return false, false
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(1500 * time.Millisecond))

	if err := writeADBPacket(rawConn, adbPacket{
		cmd:  cmdCNXN,
		arg0: adbVersion,
		arg1: adbMaxInboundPacket,
		data: []byte("host::features=shell_v2,cmd\x00"),
	}); err != nil {
		return false, false
	}
	pkt, err := readADBPacket(rawConn, true)
	if err != nil || pkt.cmd != cmdSTLS {
		return false, false
	}
	if err := writeADBPacket(rawConn, adbPacket{
		cmd:  cmdSTLS,
		arg0: adbStlsVersion,
		arg1: 0,
	}); err != nil {
		return false, false
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &ident.tlsCert, nil
		},
	})
	if err := tlsConn.Handshake(); err != nil {
		return false, isWirelessCertRejectedError(err)
	}
	pkt, err = readADBPacket(tlsConn, true)
	if err != nil {
		return false, isWirelessCertRejectedError(err)
	}
	return pkt.cmd == cmdCNXN, false
}

// scanLocalWirelessAdbPort finds this device's active Wireless Debugging TLS port
// on 127.0.0.1 when mDNS (_adb-tls-connect._tcp) and service.adb.tls.port are unavailable.
func scanLocalWirelessAdbPort(ident *wirelessIdentity, minPort, maxPort, skipPort int) (string, error) {
	if minPort < 1 {
		minPort = 1
	}
	if maxPort > 65535 {
		maxPort = 65535
	}
	if minPort > maxPort {
		return "", errors.New("invalid loopback scan port range")
	}

	var found atomic.Bool
	var certRejected atomic.Bool
	var foundAddr string
	var mu sync.Mutex

	ports := make(chan int, 256)
	workers := 96
	if span := maxPort - minPort + 1; span < workers {
		workers = span
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range ports {
				if found.Load() {
					return
				}
				if port == skipPort {
					continue
				}
				addr := fmt.Sprintf("127.0.0.1:%d", port)
				c, err := net.DialTimeout("tcp4", addr, 60*time.Millisecond)
				if err != nil {
					continue
				}
				_ = c.Close()
				if found.Load() {
					return
				}
				matched, rejected := probeLoopbackAdbTlsPort(addr, ident)
				if rejected {
					certRejected.Store(true)
					continue
				}
				if matched {
					mu.Lock()
					if !found.Load() {
						foundAddr = addr
						found.Store(true)
					}
					mu.Unlock()
					return
				}
			}
		}()
	}

	for port := minPort; port <= maxPort; port++ {
		if found.Load() {
			break
		}
		ports <- port
	}
	close(ports)
	wg.Wait()

	if found.Load() && foundAddr != "" {
		return foundAddr, nil
	}
	if certRejected.Load() {
		return "", wirelessPairingRequiredError(errors.New("tls: unknown certificate"))
	}
	return "", fmt.Errorf("WIRELESS_DEBUGGING_INACTIVE: active Wireless Debugging port not found on 127.0.0.1:%d-%d (ensure Wi-Fi is connected and Wireless Debugging is enabled with 'Always allow on this network')", minPort, maxPort)
}

// runWirelessBootstrap connects to Android's local adbd over TLS 1.3 (A_STLS),
// grants self-healing permissions, and launches our detached UID 2000 -local-adbd daemon.
func runWirelessBootstrap(
	connectAddr string,
	identityPath string,
	localListenAddr string,
	hostAdbPubkeyPath string,
	appPkg string,
) error {
	ident, err := loadOrCreateWirelessIdentity(identityPath)
	if err != nil {
		return err
	}
	pubRaw, err := os.ReadFile(hostAdbPubkeyPath)
	if err != nil {
		return fmt.Errorf("failed reading host adbkey.pub: %w", err)
	}
	pubLine := strings.TrimSpace(string(pubRaw))
	if _, err := parseAndroidRSAPublicKey(pubLine); err != nil {
		return fmt.Errorf("invalid host adbkey.pub: %w", err)
	}

	selfBin, err := os.Executable()
	if err != nil {
		return err
	}

	safeTag := "default"
	if appPkg != "" {
		if !validPkgNameRe.MatchString(appPkg) {
			return errors.New("invalid package name")
		}
		safeTag = strings.NewReplacer(".", "_", "-", "_").Replace(appPkg)
	}

	tmpBin := "/data/local/tmp/hermes-adbd-" + safeTag
	tmpPub := "/data/local/tmp/hermes-adbkey-" + safeTag + ".pub"
	tmpLog := "/data/local/tmp/hermes-adbd-" + safeTag + ".log"

	var script strings.Builder
	if appPkg != "" {
		fmt.Fprintf(&script, "dumpsys deviceidle whitelist +%s >/dev/null 2>&1 || true; ", appPkg)
		fmt.Fprintf(&script, "cmd appops set %s RUN_ANY_IN_BACKGROUND allow >/dev/null 2>&1 || true; ", appPkg)
		fmt.Fprintf(&script, "am set-standby-bucket %s active >/dev/null 2>&1 || true; ", appPkg)
		fmt.Fprintf(&script, "pm grant %s android.permission.WRITE_SECURE_SETTINGS >/dev/null 2>&1 || true; ", appPkg)
		fmt.Fprintf(&script, "pm grant %s android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true; ", appPkg)
		fmt.Fprintf(&script, "pm grant %s android.permission.NEARBY_WIFI_DEVICES >/dev/null 2>&1 || true; ", appPkg)
		fmt.Fprintf(&script, "pm grant %s android.permission.ACCESS_FINE_LOCATION >/dev/null 2>&1 || true; ", appPkg)
		fmt.Fprintf(&script, "pm grant %s android.permission.ACCESS_COARSE_LOCATION >/dev/null 2>&1 || true; ", appPkg)
	}
	script.WriteString("settings put global adb_allowed_connection_time 0 >/dev/null 2>&1 || true; ")
	script.WriteString("settings put global settings_enable_monitor_phantom_procs false >/dev/null 2>&1 || true; ")
	script.WriteString("settings put global wifi_sleep_policy 2 >/dev/null 2>&1 || true; ")
	pubB64 := base64.StdEncoding.EncodeToString([]byte(pubLine + "\n"))
	fmt.Fprintf(&script, "printf '%%s' %s | base64 -d > %s && chmod 600 %s; ",
		shellSingleQuote(pubB64), shellSingleQuote(tmpPub), shellSingleQuote(tmpPub))
	fmt.Fprintf(&script, "cp %s %s && chmod 700 %s; ",
		shellSingleQuote(selfBin), shellSingleQuote(tmpBin), shellSingleQuote(tmpBin))
	fmt.Fprintf(&script, "if ! %s -ping-adbd -adb-listen %s >/dev/null 2>&1; then ",
		shellSingleQuote(tmpBin), shellSingleQuote(localListenAddr))
	fmt.Fprintf(&script, "nohup %s -local-adbd -adb-listen %s -adb-pubkey %s </dev/null >%s 2>&1 & ",
		shellSingleQuote(tmpBin), shellSingleQuote(localListenAddr), shellSingleQuote(tmpPub), shellSingleQuote(tmpLog))
	script.WriteString("sleep 1; fi; echo HERMES_BOOTSTRAP_DONE")

	var out string
	var usedAddr string
	var lastErr error

	// 1. Try candidate addresses in priority order (explicit/NSD, getprop service.adb.tls.port, saved port).
	candidates := wirelessConnectCandidates(connectAddr, func(prop string) string {
		return getPropSafe(prop, "")
	})
	if len(candidates) == 0 {
		lastErr = errors.New("active Wireless Debugging port not found (service.adb.tls.port unset)")
	}
	for _, cand := range candidates {
		if shellOut, serr := runAdbShellCommandOverTLS(cand, ident, script.String()); serr == nil {
			out = shellOut
			usedAddr = cand
			break
		} else if isWirelessCertRejectedError(serr) {
			return wirelessPairingRequiredError(serr)
		} else {
			lastErr = serr
		}
	}

	// 2. Fallback: fast concurrent loopback scan (works after reboot on mDNS-silent devices).
	if usedAddr == "" {
		skipPort := parsePortFromAddr(localListenAddr)
		scannedAddr, serr := scanLocalWirelessAdbPort(ident, 30000, 65535, skipPort)
		if serr != nil {
			if lastErr != nil {
				return fmt.Errorf("%v; loopback scan fallback failed: %w", lastErr, serr)
			}
			return serr
		}
		shellOut, serr := runAdbShellCommandOverTLS(scannedAddr, ident, script.String())
		if serr != nil {
			return serr
		}
		out = shellOut
		usedAddr = scannedAddr
	}

	if p := parsePortFromAddr(usedAddr); p > 0 {
		fmt.Printf("WIRELESS_BOOTSTRAP_PORT=%d\n", p)
	}
	for i := 0; i < 15; i++ {
		if pingLocalADBD(localListenAddr) {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("bootstrap shell ran (%s) but local adbd did not respond on %s", strings.TrimSpace(out), localListenAddr)
}
