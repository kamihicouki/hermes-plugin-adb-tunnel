// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

// Generalized non-root Android Reverse SSH ADB tunnel client & Shizuku ADB daemon.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	defaultKeepaliveInterval = 55 * time.Second
	defaultKeepaliveTimeout  = 15 * time.Second
)

type tunnelConfig struct {
	Endpoint        string `json:"endpoint"`
	HostFingerprint string `json:"host_fingerprint"`
	DeviceID        string `json:"device_id"`
	AssignedPort    int    `json:"assigned_port"`
	KeyPath         string `json:"key_path"`
	AdbPubkeyPath   string `json:"adb_pubkey_path,omitempty"`
}

type pairInfoResponse struct {
	DeviceID     string `json:"device_id"`
	AssignedPort int    `json:"assigned_port"`
	AdbPubkey    string `json:"adb_pubkey"`
}

func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadOrCreateKey(path string, create bool) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && create {
		_, secret, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(secret)
		if err != nil {
			return nil, err
		}
		data = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if err := writeFileAtomic0600(path, data); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(data)
}

func pinnedHostKeyCallback(expectedFingerprintURLSafe string) ssh.HostKeyCallback {
	expected := strings.TrimSpace(expectedFingerprintURLSafe)
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if key.Type() != ssh.KeyAlgoED25519 {
			return fmt.Errorf("unexpected host key algorithm: %s", key.Type())
		}
		sum := sha256.Sum256(key.Marshal())
		actual := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
			return errors.New("server host key fingerprint mismatch")
		}
		return nil
	}
}

func deviceModel() string {
	out, err := exec.Command("/system/bin/getprop", "ro.product.model").Output()
	if err != nil {
		return "Android"
	}
	m := strings.TrimSpace(string(out))
	if m == "" {
		return "Android"
	}
	return m
}

func parsePairingURI(rawURI string) (endpoint, hostFP, token string, err error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		// Never include the raw URI (which contains the pairing token) in error messages.
		return "", "", "", errors.New("invalid pairing URI syntax")
	}
	if u.Scheme != "hermes-adb" || u.Host != "pair" {
		return "", "", "", fmt.Errorf("unsupported URI scheme/host: %s://%s", u.Scheme, u.Host)
	}
	q := u.Query()
	endpoint = strings.TrimSpace(q.Get("ep"))
	hostFP = strings.TrimSpace(q.Get("hk"))
	if hostFP == "" {
		hostFP = strings.TrimSpace(q.Get("fp"))
	}
	token = strings.TrimSpace(q.Get("tk"))
	if token == "" {
		token = strings.TrimSpace(q.Get("t"))
	}
	if endpoint == "" || hostFP == "" || token == "" {
		return "", "", "", errors.New("pairing URI missing required parameters (ep, hk, tk)")
	}
	return endpoint, hostFP, token, nil
}

func runPair(pairURI, keyPath, configPath, adbPubkeyPath string) error {
	endpoint, hostFP, token, err := parsePairingURI(pairURI)
	if err != nil {
		return err
	}
	signer, err := loadOrCreateKey(keyPath, true)
	if err != nil {
		return fmt.Errorf("device key error: %w", err)
	}
	cfg := &ssh.ClientConfig{
		User:              "pair:" + token,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   pinnedHostKeyCallback(hostFP),
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		Timeout:           12 * time.Second,
	}
	tcpConn, err := net.DialTimeout("tcp", endpoint, 12*time.Second)
	if err != nil {
		return fmt.Errorf("pairing tcp dial failed: %w", err)
	}
	defer tcpConn.Close()
	_ = tcpConn.SetDeadline(time.Now().Add(15 * time.Second))
	sshConn, chans, reqs, err := ssh.NewClientConn(tcpConn, endpoint, cfg)
	if err != nil {
		return fmt.Errorf("pairing ssh handshake failed: %w", err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	reqBody, _ := json.Marshal(map[string]string{"model": deviceModel()})
	ok, respPayload, err := client.SendRequest("adb-pair-info@hermes", true, reqBody)
	_ = tcpConn.SetDeadline(time.Time{})
	if err != nil || !ok {
		return fmt.Errorf("adb-pair-info@hermes failed (ok=%v err=%v)", ok, err)
	}

	var info pairInfoResponse
	if err := json.Unmarshal(respPayload, &info); err != nil {
		return fmt.Errorf("invalid pair-info response: %w", err)
	}
	if info.DeviceID == "" || info.AssignedPort <= 0 {
		return errors.New("incomplete pair-info response from server")
	}
	if adbPubkeyPath != "" && strings.TrimSpace(info.AdbPubkey) == "" {
		return errors.New("server returned empty adb_pubkey; refusing to save incomplete pairing")
	}

	if adbPubkeyPath != "" {
		if err := writeFileAtomic0600(adbPubkeyPath, []byte(strings.TrimSpace(info.AdbPubkey)+"\n")); err != nil {
			return fmt.Errorf("failed saving adbkey.pub: %w", err)
		}
	}

	saved := tunnelConfig{
		Endpoint:        endpoint,
		HostFingerprint: hostFP,
		DeviceID:        info.DeviceID,
		AssignedPort:    info.AssignedPort,
		KeyPath:         keyPath,
		AdbPubkeyPath:   adbPubkeyPath,
	}
	if configPath != "" {
		rawCfg, err := json.MarshalIndent(saved, "", "  ")
		if err != nil {
			return err
		}
		if err := writeFileAtomic0600(configPath, rawCfg); err != nil {
			return fmt.Errorf("failed saving config: %w", err)
		}
	}
	fmt.Println(strings.TrimSpace(string(respPayload)))
	return nil
}

func forwardDirect(remote net.Conn, targetAddr string) {
	defer remote.Close()
	local, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
	if err != nil {
		return
	}
	defer local.Close()

	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(local, remote)
		if tcp, ok := local.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		close(done)
	}()
	_, _ = io.Copy(remote, local)
	if cw, ok := remote.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
}

func runRelayOnce(
	endpoint string,
	cfg *ssh.ClientConfig,
	remotePort int,
	targetAddr string,
	keepaliveInterval time.Duration,
	keepaliveTimeout time.Duration,
) error {
	tcp, err := net.DialTimeout("tcp", endpoint, 10*time.Second)
	if err != nil {
		return err
	}
	defer tcp.Close()
	_ = tcp.SetDeadline(time.Now().Add(12 * time.Second))
	conn, chans, reqs, err := ssh.NewClientConn(tcp, endpoint, cfg)
	if err != nil {
		return err
	}
	_ = tcp.SetDeadline(time.Time{})
	client := ssh.NewClient(conn, chans, reqs)
	defer client.Close()

	stopped := make(chan struct{})
	go func() {
		_ = client.Wait()
		close(stopped)
	}()

	// LTE-tuned keepalive (default 55s interval / 15s timeout).
	go func() {
		ticker := time.NewTicker(keepaliveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopped:
				return
			case <-ticker.C:
				replyCh := make(chan error, 1)
				go func() {
					_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
					replyCh <- err
				}()
				select {
				case err := <-replyCh:
					if err != nil {
						_ = client.Close()
						return
					}
				case <-time.After(keepaliveTimeout):
					_ = client.Close()
					return
				case <-stopped:
					return
				}
			}
		}
	}()

	bindAddr := fmt.Sprintf("127.0.0.1:%d", remotePort)
	listener, err := client.Listen("tcp", bindAddr)
	if err != nil {
		return fmt.Errorf("remote listen %s failed: %w", bindAddr, err)
	}
	defer listener.Close()
	log.Printf("tunnel established remote=%s target=%s", listener.Addr().String(), targetAddr)

	for {
		c, err := listener.Accept()
		if err != nil {
			return err
		}
		go forwardDirect(c, targetAddr)
	}
}

func runDirectShizukuADBD(listenAddr, pubkeyPath string, pubkeyFromStdin bool) {
	if !strings.HasPrefix(listenAddr, "127.0.0.1:") {
		log.Fatalf("refusing to bind non-loopback address: %s", listenAddr)
	}
	var pubRaw []byte
	var err error
	if pubkeyFromStdin {
		pubRaw, err = io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			log.Fatalf("failed reading adbkey.pub from stdin: %v", err)
		}
	} else {
		if pubkeyPath == "" {
			log.Fatal("-adb-pubkey or -adb-pubkey-stdin is required for -shizuku-adbd")
		}
		pubRaw, err = os.ReadFile(pubkeyPath)
		if err != nil {
			log.Fatalf("failed reading adbkey.pub: %v", err)
		}
	}
	allowedKey, err := parseAndroidRSAPublicKey(string(pubRaw))
	if err != nil {
		log.Fatalf("invalid adbkey.pub: %v", err)
	}
	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		log.Fatalf("failed listening on %s: %v", listenAddr, err)
	}
	defer ln.Close()
	log.Printf("shizuku_adbd_ready addr=%s", ln.Addr().String())
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatalf("shizuku_adbd accept failed: %v", err)
		}
		go serveADBConn(conn, allowedKey, startLocalCommand)
	}
}

func main() {
	shizukuADBD := flag.Bool("shizuku-adbd", false, "run local ADB daemon under Shizuku UID 2000")
	adbListen := flag.String("adb-listen", "127.0.0.1:15555", "loopback listen address for -shizuku-adbd")
	adbPubkey := flag.String("adb-pubkey", "", "path to host adbkey.pub (written by -pair, read by -shizuku-adbd)")
	adbPubkeyStdin := flag.Bool("adb-pubkey-stdin", false, "read host adbkey.pub from stdin (for Shizuku UID 2000)")

	pairURI := flag.String("pair", "", "one-time QR pairing URI (hermes-adb://pair?...)")
	keyFile := flag.String("key", "", "device Ed25519 private key path")
	configFile := flag.String("config", "", "path to tunnel_config.json")
	targetAddr := flag.String("target", "127.0.0.1:15555", "local ADB daemon target address")
	keepaliveInterval := flag.Duration("keepalive-interval", defaultKeepaliveInterval, "SSH keepalive interval")
	keepaliveTimeout := flag.Duration("keepalive-timeout", defaultKeepaliveTimeout, "SSH keepalive timeout")
	flag.Parse()

	if *shizukuADBD {
		runDirectShizukuADBD(*adbListen, *adbPubkey, *adbPubkeyStdin)
		return
	}

	if *pairURI != "" {
		if *keyFile == "" {
			log.Fatal("-pair requires -key")
		}
		if err := runPair(*pairURI, *keyFile, *configFile, *adbPubkey); err != nil {
			log.Fatal(err)
		}
		return
	}

	if *configFile == "" {
		log.Fatal("relay mode requires -config")
	}
	rawCfg, err := os.ReadFile(*configFile)
	if err != nil {
		log.Fatalf("failed reading config: %v", err)
	}
	var tc tunnelConfig
	if err := json.Unmarshal(rawCfg, &tc); err != nil {
		log.Fatalf("invalid config json: %v", err)
	}
	if tc.Endpoint == "" || tc.HostFingerprint == "" || tc.KeyPath == "" {
		log.Fatal("config missing endpoint, host_fingerprint, or key_path")
	}

	signer, err := loadOrCreateKey(tc.KeyPath, false)
	if err != nil {
		log.Fatalf("device key unreadable: %v", err)
	}
	cfg := &ssh.ClientConfig{
		User:              "hermes-adb",
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   pinnedHostKeyCallback(tc.HostFingerprint),
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		Timeout:           12 * time.Second,
	}

	kaInt := *keepaliveInterval
	if kaInt < 15*time.Second {
		kaInt = 15 * time.Second
	}
	kaOut := *keepaliveTimeout
	if kaOut < 5*time.Second {
		kaOut = 5 * time.Second
	}

	backoff := 2 * time.Second
	for {
		start := time.Now()
		err := runRelayOnce(tc.Endpoint, cfg, tc.AssignedPort, *targetAddr, kaInt, kaOut)
		if time.Since(start) > 30*time.Second {
			backoff = 2 * time.Second
		} else {
			backoff *= 2
			if backoff > 60*time.Second {
				backoff = 60 * time.Second
			}
		}
		log.Printf("tunnel disconnected err=%v retry_in=%s", err, backoff)
		time.Sleep(backoff)
	}
}
