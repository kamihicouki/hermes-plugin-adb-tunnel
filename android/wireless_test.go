// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAdbShellPresentsPairedCertificateWithFingerprintCAHint(t *testing.T) {
	dir := t.TempDir()
	clientIdentity, err := loadOrCreateWirelessIdentity(filepath.Join(dir, "client.pem"))
	if err != nil {
		t.Fatal(err)
	}
	serverIdentity, err := loadOrCreateWirelessIdentity(filepath.Join(dir, "server.pem"))
	if err != nil {
		t.Fatal(err)
	}
	caName, err := asn1.Marshal(pkix.Name{CommonName: "ADB key fingerprint"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	hints := x509.NewCertPool()
	hints.AddCert(&x509.Certificate{RawSubject: caName})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serve := func() error {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := readADBPacket(conn, true); err != nil {
			return err
		}
		if err := writeADBPacket(conn, adbPacket{cmd: cmdSTLS, arg0: adbStlsVersion}); err != nil {
			return err
		}
		if _, err := readADBPacket(conn, true); err != nil {
			return err
		}
		server := tls.Server(conn, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{serverIdentity.tlsCert},
			ClientAuth:   tls.RequireAnyClientCert,
			ClientCAs:    hints,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) != 1 || !bytes.Equal(rawCerts[0], clientIdentity.tlsCert.Certificate[0]) {
					return errors.New("unexpected ADB client certificate")
				}
				return nil
			},
		})
		if err := writeADBPacket(server, adbPacket{cmd: cmdCNXN, arg0: adbVersion}); err != nil {
			return err
		}
		open, err := readADBPacket(server, true)
		if err != nil {
			return err
		}
		if open.cmd != cmdOPEN || string(open.data) != "shell:id\x00" {
			return errors.New("unexpected ADB shell request")
		}
		return writeADBPacket(server, adbPacket{cmd: cmdCLSE, arg1: open.arg0})
	}
	serverResult := make(chan error, 1)
	go func() { serverResult <- serve() }()
	if _, err := runAdbShellCommandOverTLS(listener.Addr().String(), clientIdentity, "id"); err != nil {
		t.Fatalf("ADB shell over TLS: %v", err)
	}
	if err := <-serverResult; err != nil {
		t.Fatal(err)
	}
}

func TestScanLocalWirelessAdbPortFindsMockServer(t *testing.T) {
	dir := t.TempDir()
	clientIdentity, err := loadOrCreateWirelessIdentity(filepath.Join(dir, "client.pem"))
	if err != nil {
		t.Fatal(err)
	}
	serverIdentity, err := loadOrCreateWirelessIdentity(filepath.Join(dir, "server.pem"))
	if err != nil {
		t.Fatal(err)
	}

	// Decoy non-ADB listener that accepts TCP and closes immediately.
	decoy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer decoy.Close()
	go func() {
		for {
			c, err := decoy.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// Mock A_STLS server on an ephemeral loopback port.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	adbPort := listener.Addr().(*net.TCPAddr).Port
	decoyPort := decoy.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err := readADBPacket(c, true); err != nil {
					return
				}
				if err := writeADBPacket(c, adbPacket{cmd: cmdSTLS, arg0: adbStlsVersion}); err != nil {
					return
				}
				if _, err := readADBPacket(c, true); err != nil {
					return
				}
				tlsSrv := tls.Server(c, &tls.Config{
					MinVersion:   tls.VersionTLS13,
					Certificates: []tls.Certificate{serverIdentity.tlsCert},
					ClientAuth:   tls.RequireAnyClientCert,
				})
				if err := tlsSrv.Handshake(); err != nil {
					return
				}
				_ = writeADBPacket(tlsSrv, adbPacket{cmd: cmdCNXN, arg0: adbVersion})
			}(conn)
		}
	}()

	minPort := adbPort - 5
	maxPort := adbPort + 5
	if decoyPort < minPort && adbPort-decoyPort < 50 {
		minPort = decoyPort
	}
	if decoyPort > maxPort && decoyPort-adbPort < 50 {
		maxPort = decoyPort
	}
	got, err := scanLocalWirelessAdbPort(clientIdentity, minPort, maxPort, 0)
	if err != nil {
		t.Fatalf("scanLocalWirelessAdbPort failed: %v", err)
	}
	if got != listener.Addr().String() {
		t.Fatalf("expected %s, got %s", listener.Addr().String(), got)
	}
}

func TestScanLocalWirelessAdbPortReportsCertRejection(t *testing.T) {
	dir := t.TempDir()
	clientIdentity, err := loadOrCreateWirelessIdentity(filepath.Join(dir, "client.pem"))
	if err != nil {
		t.Fatal(err)
	}
	serverIdentity, err := loadOrCreateWirelessIdentity(filepath.Join(dir, "server.pem"))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	adbPort := listener.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err := readADBPacket(c, true); err != nil {
					return
				}
				if err := writeADBPacket(c, adbPacket{cmd: cmdSTLS, arg0: adbStlsVersion}); err != nil {
					return
				}
				if _, err := readADBPacket(c, true); err != nil {
					return
				}
				tlsSrv := tls.Server(c, &tls.Config{
					MinVersion:   tls.VersionTLS13,
					Certificates: []tls.Certificate{serverIdentity.tlsCert},
					ClientAuth:   tls.RequireAndVerifyClientCert,
					ClientCAs:    x509.NewCertPool(), // Reject any untrusted client cert with unknown certificate
				})
				_ = tlsSrv.Handshake()
			}(conn)
		}
	}()

	_, err = scanLocalWirelessAdbPort(clientIdentity, adbPort, adbPort, 0)
	if err == nil {
		t.Fatal("expected WIRELESS_PAIRING_REQUIRED error, got nil")
	}
	if !strings.Contains(err.Error(), "WIRELESS_PAIRING_REQUIRED") {
		t.Fatalf("expected WIRELESS_PAIRING_REQUIRED in error, got: %v", err)
	}
}

func TestEncodeAndParseAndroidRSAPublicKey(t *testing.T) {
	dir := t.TempDir()
	ident, err := loadOrCreateWirelessIdentity(filepath.Join(dir, "wireless.pem"))
	if err != nil {
		t.Fatalf("loadOrCreateWirelessIdentity: %v", err)
	}
	parsed, err := parseAndroidRSAPublicKey(ident.adbPubLine)
	if err != nil {
		t.Fatalf("parseAndroidRSAPublicKey: %v", err)
	}
	if parsed.N.Cmp(ident.privKey.PublicKey.N) != 0 || parsed.E != ident.privKey.PublicKey.E {
		t.Fatalf("round-trip RSA public key mismatch")
	}

	// Reload from disk and ensure identical key
	ident2, err := loadOrCreateWirelessIdentity(filepath.Join(dir, "wireless.pem"))
	if err != nil {
		t.Fatalf("reload wireless identity: %v", err)
	}
	if ident2.adbPubLine != ident.adbPubLine {
		t.Fatalf("expected persistent wireless identity across reloads")
	}
}

func TestSpake2ClientServerAndRealAdbPairInterop(t *testing.T) {
	dir := t.TempDir()
	srvIdent, err := loadOrCreateWirelessIdentity(filepath.Join(dir, "srv.pem"))
	if err != nil {
		t.Fatalf("server identity: %v", err)
	}

	// Spin up an in-process Android adbd Wireless Debugging pairing server (roleBob)
	startMockPairingServer := func(code string) (string, <-chan string, <-chan error) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		gotKeyCh := make(chan string, 1)
		errCh := make(chan error, 1)

		go func() {
			defer ln.Close()
			raw, err := ln.Accept()
			if err != nil {
				errCh <- err
				return
			}
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(10 * time.Second))

			tlsSrv := tls.Server(raw, &tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{srvIdent.tlsCert},
				ClientAuth:   tls.RequestClientCert,
			})
			if err := tlsSrv.Handshake(); err != nil {
				errCh <- err
				return
			}
			st := tlsSrv.ConnectionState()
			exported, err := st.ExportKeyingMaterial(adbTlsExporterLabel, nil, 64)
			if err != nil {
				errCh <- err
				return
			}
			pw := append([]byte(code), exported...)

			bob := newSpake2Ctx(spake2RoleBob, adbPairServerName, adbPairClientName)
			myMsg, err := bob.generateMsg(pw)
			if err != nil {
				errCh <- err
				return
			}
			if err := writePairingPacket(tlsSrv, pairingPacketTypeSpakeMsg, myMsg[:]); err != nil {
				errCh <- err
				return
			}
			pktType, clientMsg, err := readPairingPacket(tlsSrv)
			if err != nil {
				errCh <- err
				return
			}
			if pktType != pairingPacketTypeSpakeMsg {
				errCh <- err
				return
			}
			shared, err := bob.processMsg(clientMsg)
			if err != nil {
				errCh <- err
				return
			}
			ciph, err := newAdbPairingCipher(shared)
			if err != nil {
				errCh <- err
				return
			}

			var srvPeer [adbPeerInfoSize]byte
			srvPeer[0] = adbPeerInfoTypeRSAPubKey
			copy(srvPeer[1:], []byte("android-guid\x00"))
			if err := writePairingPacket(tlsSrv, pairingPacketTypePeerInfo, ciph.encrypt(srvPeer[:])); err != nil {
				errCh <- err
				return
			}

			pType, encClientPeer, err := readPairingPacket(tlsSrv)
			if err != nil {
				errCh <- err
				return
			}
			if pType != pairingPacketTypePeerInfo {
				errCh <- err
				return
			}
			plain, err := ciph.decrypt(encClientPeer)
			if err != nil {
				errCh <- err
				return
			}
			idx := bytes.IndexByte(plain[1:], 0)
			if idx < 0 {
				idx = len(plain) - 1
			}
			gotKeyCh <- string(plain[1 : 1+idx])
		}()
		return ln.Addr().String(), gotKeyCh, errCh
	}

	// 1. Test our Go runWirelessPair client against our Go Bob server
	addr1, gotCh1, errCh1 := startMockPairingServer("482915")
	cliPem := filepath.Join(dir, "cli.pem")
	if err := runWirelessPair(addr1, "482915", cliPem); err != nil {
		t.Fatalf("runWirelessPair failed: %v", err)
	}
	select {
	case got := <-gotCh1:
		if !strings.Contains(got, "hermes@android") {
			t.Fatalf("unexpected client peer info: %q", got)
		}
	case err := <-errCh1:
		t.Fatalf("mock server error: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for server peer info")
	}

	// 2. Test wrong pairing code rejection
	addrBad, _, _ := startMockPairingServer("482915")
	if err := runWirelessPair(addrBad, "999999", cliPem); err == nil {
		t.Fatal("expected wrong pairing code to fail")
	}

	// 3. Interoperability test against REAL AOSP `adb pair` binary if installed!
	adbPath, err := exec.LookPath("adb")
	if err != nil {
		adbPath = "/opt/homebrew/bin/adb"
	}
	if _, statErr := exec.LookPath(adbPath); statErr == nil {
		// Use an isolated ANDROID_ADB_SERVER_PORT so unit tests never kill or hijack the host's tcp:5037 adb server.
		probeLn, lnErr := net.Listen("tcp4", "127.0.0.1:0")
		if lnErr == nil {
			isolatedPort := probeLn.Addr().(*net.TCPAddr).Port
			_ = probeLn.Close()
			adbEnv := append(
				exec.Command(adbPath).Environ(),
				"HOME="+dir,
				"ADB_VENDOR_KEYS="+dir,
				"ANDROID_ADB_SERVER_PORT="+itoa(isolatedPort),
			)
			defer func() {
				killCmd := exec.Command(adbPath, "kill-server")
				killCmd.Env = adbEnv
				_ = killCmd.Run()
			}()

			addrReal, gotReal, errReal := startMockPairingServer("731604")
			cmd := exec.Command(adbPath, "pair", addrReal, "731604")
			cmd.Env = adbEnv
			out, err := cmd.CombinedOutput()
			if err != nil {
				select {
				case srvErr := <-errReal:
					t.Fatalf("real `adb pair` reached mock server and failed: srvErr=%v adbErr=%v out=%s", srvErr, err, string(out))
				case <-time.After(250 * time.Millisecond):
					t.Logf("skipping real `adb pair` check (local adb daemon unavailable in sandbox): %v (%s)", err, strings.TrimSpace(string(out)))
				}
			} else {
				select {
				case got := <-gotReal:
					if len(got) < 32 {
						t.Fatalf("unexpected key from real adb pair: %q", got)
					}
				case srvErr := <-errReal:
					t.Fatalf("server error with real adb pair: %v", srvErr)
				case <-time.After(5 * time.Second):
					t.Fatal("timeout waiting for real adb pair")
				}
			}
		}
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func TestWirelessConnectCandidatesPriorityAndDedup(t *testing.T) {
	mockProps := func(prop string) string {
		switch prop {
		case "service.adb.tls.port":
			return "41234"
		case "service.adb.tcp.port":
			return "5555"
		default:
			return ""
		}
	}

	// auto,savedPort should prioritize current getprop TLS port before stale saved port.
	got := wirelessConnectCandidates("auto,127.0.0.1:37777", mockProps)
	want := []string{"127.0.0.1:41234", "127.0.0.1:5555", "127.0.0.1:37777"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("idx %d: got %s, want %s (full=%v)", i, got[i], want[i], got)
		}
	}

	// Explicit port should come first, with getprop ports as deduplicated fallbacks.
	got2 := wirelessConnectCandidates("127.0.0.1:39999", mockProps)
	want2 := []string{"127.0.0.1:39999", "127.0.0.1:41234", "127.0.0.1:5555"}
	if len(got2) != len(want2) {
		t.Fatalf("got %v, want %v", got2, want2)
	}
	for i := range want2 {
		if got2[i] != want2[i] {
			t.Fatalf("idx %d: got %s, want %s (full=%v)", i, got2[i], want2[i], got2)
		}
	}
}
