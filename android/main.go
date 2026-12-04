// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

// Generalized non-root Android Reverse SSH (WebSocket + TCP) ADB tunnel client & UID 2000 local ADBD.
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
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// 75s stays safely below Cloudflare's 100s WebSocket idle timeout while
	// halving LTE/5G RRC_CONNECTED radio tail wakeups compared to 40s.
	defaultKeepaliveInterval   = 75 * time.Second
	defaultWSKeepaliveInterval = 75 * time.Second
	defaultKeepaliveTimeout    = 15 * time.Second
)

type tunnelConfig struct {
	Endpoint             string `json:"endpoint"`
	HostFingerprint      string `json:"host_fingerprint"`
	DeviceID             string `json:"device_id"`
	AssignedPort         int    `json:"assigned_port"`
	KeyPath              string `json:"key_path"`
	AdbPubkeyPath        string `json:"adb_pubkey_path,omitempty"`
	TargetAddr           string `json:"target_addr,omitempty"`
	KeepaliveSeconds     int    `json:"keepalive_seconds,omitempty"`
	CfAccessClientID     string `json:"cf_access_client_id,omitempty"`
	CfAccessClientSecret string `json:"cf_access_client_secret,omitempty"`
}

type pairInfoResponse struct {
	DeviceID     string `json:"device_id"`
	AssignedPort int    `json:"assigned_port"`
	AdbPubkey    string `json:"adb_pubkey"`
}

type parsedPairParams struct {
	Endpoint             string
	HostFP               string
	Token                string
	CfAccessClientID     string
	CfAccessClientSecret string
}

func (tc tunnelConfig) wsHeaders() map[string]string {
	if strings.TrimSpace(tc.CfAccessClientID) == "" || strings.TrimSpace(tc.CfAccessClientSecret) == "" {
		return nil
	}
	return map[string]string{
		"CF-Access-Client-Id":     strings.TrimSpace(tc.CfAccessClientID),
		"CF-Access-Client-Secret": strings.TrimSpace(tc.CfAccessClientSecret),
	}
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

func resolveEnrollURLIfNeeded(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") {
		return trimmed, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("invalid enrollment URL")
	}
	q := u.Query()
	q.Set("format", "json")
	u.RawQuery = q.Encode()

	hc := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest("GET", u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("enrollment URL fetch failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("enrollment URL returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if err != nil {
		return "", err
	}
	var obj struct {
		OK         bool   `json:"ok"`
		PairingURI string `json:"pairing_uri"`
	}
	if err := json.Unmarshal(body, &obj); err != nil || !obj.OK || strings.TrimSpace(obj.PairingURI) == "" {
		return "", errors.New("invalid enrollment JSON response")
	}
	return strings.TrimSpace(obj.PairingURI), nil
}

func parsePairingURI(rawURI string) (parsedPairParams, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return parsedPairParams{}, errors.New("invalid pairing URI syntax")
	}
	if u.Scheme != "hermes-adb" || u.Host != "pair" {
		return parsedPairParams{}, fmt.Errorf("unsupported URI scheme/host: %s://%s", u.Scheme, u.Host)
	}
	q := u.Query()
	endpoint := strings.TrimSpace(q.Get("ep"))
	hostFP := strings.TrimSpace(q.Get("hk"))
	if hostFP == "" {
		hostFP = strings.TrimSpace(q.Get("fp"))
	}
	token := strings.TrimSpace(q.Get("tk"))
	if token == "" {
		token = strings.TrimSpace(q.Get("t"))
	}
	if endpoint == "" || hostFP == "" || token == "" {
		return parsedPairParams{}, errors.New("pairing URI missing required parameters (ep, hk, tk)")
	}
	return parsedPairParams{
		Endpoint:             endpoint,
		HostFP:               hostFP,
		Token:                token,
		CfAccessClientID:     strings.TrimSpace(q.Get("cid")),
		CfAccessClientSecret: strings.TrimSpace(q.Get("csc")),
	}, nil
}

func runPair(rawPairInput, keyPath, configPath, adbPubkeyPath, saveTargetAddr string, saveKeepaliveSec int) error {
	pairURI, err := resolveEnrollURLIfNeeded(rawPairInput)
	if err != nil {
		return err
	}
	params, err := parsePairingURI(pairURI)
	if err != nil {
		return err
	}
	signer, err := loadOrCreateKey(keyPath, true)
	if err != nil {
		return fmt.Errorf("device key error: %w", err)
	}
	cfg := &ssh.ClientConfig{
		User:              "pair:" + params.Token,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   pinnedHostKeyCallback(params.HostFP),
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		Timeout:           12 * time.Second,
	}

	var wsHdrs map[string]string
	if params.CfAccessClientID != "" && params.CfAccessClientSecret != "" {
		wsHdrs = map[string]string{
			"CF-Access-Client-Id":     params.CfAccessClientID,
			"CF-Access-Client-Secret": params.CfAccessClientSecret,
		}
	}

	netConn, sshAddr, err := dialTunnelEndpoint(params.Endpoint, wsHdrs, 12*time.Second)
	if err != nil {
		return fmt.Errorf("pairing dial failed: %w", err)
	}
	defer netConn.Close()
	_ = netConn.SetDeadline(time.Now().Add(15 * time.Second))
	sshConn, chans, reqs, err := ssh.NewClientConn(netConn, sshAddr, cfg)
	if err != nil {
		return fmt.Errorf("pairing ssh handshake failed: %w", err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	reqBody, _ := json.Marshal(map[string]string{"model": deviceModel()})
	ok, respPayload, err := client.SendRequest("adb-pair-info@hermes", true, reqBody)
	_ = netConn.SetDeadline(time.Time{})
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

	var prev tunnelConfig
	if configPath != "" {
		if rawPrev, err := os.ReadFile(configPath); err == nil {
			_ = json.Unmarshal(rawPrev, &prev)
		}
	}
	effTarget := strings.TrimSpace(saveTargetAddr)
	if effTarget == "" {
		effTarget = strings.TrimSpace(prev.TargetAddr)
	}
	effKeepalive := saveKeepaliveSec
	if effKeepalive <= 0 {
		effKeepalive = prev.KeepaliveSeconds
	}

	saved := tunnelConfig{
		Endpoint:             params.Endpoint,
		HostFingerprint:      params.HostFP,
		DeviceID:             info.DeviceID,
		AssignedPort:         info.AssignedPort,
		KeyPath:              keyPath,
		AdbPubkeyPath:        adbPubkeyPath,
		TargetAddr:           effTarget,
		KeepaliveSeconds:     effKeepalive,
		CfAccessClientID:     params.CfAccessClientID,
		CfAccessClientSecret: params.CfAccessClientSecret,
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
	wsHeaders map[string]string,
	cfg *ssh.ClientConfig,
	remotePort int,
	targetAddr string,
	keepaliveInterval time.Duration,
	keepaliveTimeout time.Duration,
) error {
	netConn, sshAddr, err := dialTunnelEndpoint(endpoint, wsHeaders, 12*time.Second)
	if err != nil {
		return err
	}
	defer netConn.Close()
	_ = netConn.SetDeadline(time.Now().Add(15 * time.Second))
	conn, chans, reqs, err := ssh.NewClientConn(netConn, sshAddr, cfg)
	if err != nil {
		return err
	}
	_ = netConn.SetDeadline(time.Time{})
	client := ssh.NewClient(conn, chans, reqs)
	defer client.Close()

	stopped := make(chan struct{})
	go func() {
		_ = client.Wait()
		close(stopped)
	}()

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

func runLocalADBD(listenAddr, pubkeyPath string, pubkeyFromStdin bool) {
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
			log.Fatal("-adb-pubkey or -adb-pubkey-stdin is required for -local-adbd")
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
	log.Printf("local_adbd_ready addr=%s", ln.Addr().String())
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatalf("local_adbd accept failed: %v", err)
		}
		go handleLocalADBDClient(conn, allowedKey)
	}
}

func main() {
	localADBD := flag.Bool("local-adbd", false, "run local ADB daemon on loopback (UID 2000)")
	legacyADBD := flag.Bool("shizuku-adbd", false, "alias for -local-adbd")
	pingADBD := flag.Bool("ping-adbd", false, "check whether -local-adbd is responsive on -adb-listen")
	adbListen := flag.String("adb-listen", "127.0.0.1:15555", "loopback listen address for -local-adbd")
	adbPubkey := flag.String("adb-pubkey", "", "path to host adbkey.pub (written by -pair, read by -local-adbd)")
	adbPubkeyStdin := flag.Bool("adb-pubkey-stdin", false, "read host adbkey.pub from stdin")

	wirelessPairAddr := flag.String("wireless-pair", "", "Android 11+ Wireless Debugging pairing host:port")
	wirelessCode := flag.String("wireless-code", "", "6-digit Wireless Debugging pairing code")
	wirelessBootstrapAddr := flag.String("wireless-bootstrap", "", "Wireless Debugging TLS connect host:port (or 'auto')")
	wirelessKey := flag.String("wireless-key", "", "path to persistent client wireless_identity.pem")
	appPkg := flag.String("app-pkg", "", "Android applicationId for self-granting permissions during bootstrap")

	pairURI := flag.String("pair", "", "one-time QR pairing URI (hermes-adb://pair?...) or HTTPS enroll URL")
	saveTargetAddr := flag.String("save-target", "", "optional persistent target_addr saved into tunnel_config.json during -pair")
	saveKeepaliveSec := flag.Int("save-keepalive", 0, "optional persistent keepalive_seconds saved into tunnel_config.json during -pair")
	keyFile := flag.String("key", "", "device Ed25519 private key path")
	configFile := flag.String("config", "", "path to tunnel_config.json")
	targetAddr := flag.String("target", "127.0.0.1:15555", "local ADB daemon target address")
	keepaliveInterval := flag.Duration("keepalive-interval", 0, "SSH keepalive interval (0 = auto 75s)")
	keepaliveTimeout := flag.Duration("keepalive-timeout", defaultKeepaliveTimeout, "SSH keepalive timeout")
	flag.Parse()

	targetExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "target" {
			targetExplicit = true
		}
	})

	if *pingADBD {
		if pingLocalADBD(*adbListen) {
			fmt.Println("PONG")
			return
		}
		os.Exit(1)
	}

	if *localADBD || *legacyADBD {
		runLocalADBD(*adbListen, *adbPubkey, *adbPubkeyStdin)
		return
	}

	if *wirelessPairAddr != "" {
		if *wirelessKey == "" {
			log.Fatal("-wireless-pair requires -wireless-key")
		}
		if err := runWirelessPair(*wirelessPairAddr, *wirelessCode, *wirelessKey); err != nil {
			log.Fatal(err)
		}
		fmt.Println("WIRELESS_PAIR_OK")
		return
	}

	if *wirelessBootstrapAddr != "" {
		if *wirelessKey == "" || *adbPubkey == "" {
			log.Fatal("-wireless-bootstrap requires -wireless-key and -adb-pubkey")
		}
		if err := runWirelessBootstrap(*wirelessBootstrapAddr, *wirelessKey, *adbListen, *adbPubkey, *appPkg); err != nil {
			log.Fatal(err)
		}
		fmt.Println("WIRELESS_BOOTSTRAP_OK")
		return
	}

	if *pairURI != "" {
		if *keyFile == "" {
			log.Fatal("-pair requires -key")
		}
		if err := runPair(*pairURI, *keyFile, *configFile, *adbPubkey, *saveTargetAddr, *saveKeepaliveSec); err != nil {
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

	effTarget := *targetAddr
	if !targetExplicit && strings.TrimSpace(tc.TargetAddr) != "" {
		effTarget = strings.TrimSpace(tc.TargetAddr)
	}

	kaInt := *keepaliveInterval
	if kaInt <= 0 && tc.KeepaliveSeconds > 0 {
		kaInt = time.Duration(tc.KeepaliveSeconds) * time.Second
	}
	if kaInt <= 0 {
		if isWebSocketEndpoint(tc.Endpoint) {
			kaInt = defaultWSKeepaliveInterval
		} else {
			kaInt = defaultKeepaliveInterval
		}
	}
	if kaInt < 15*time.Second {
		kaInt = 15 * time.Second
	}
	kaOut := *keepaliveTimeout
	if kaOut < 5*time.Second {
		kaOut = 5 * time.Second
	}

	wsHdrs := tc.wsHeaders()
	backoff := 2 * time.Second
	for {
		start := time.Now()
		err := runRelayOnce(tc.Endpoint, wsHdrs, cfg, tc.AssignedPort, effTarget, kaInt, kaOut)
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
