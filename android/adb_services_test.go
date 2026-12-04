// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestSyncSendStatAndRecvRoundTrip(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "nested", "hello.txt")
	payload := []byte("hermes-adb-sync-roundtrip-payload-12345\n")

	var sendStream bytes.Buffer
	var hdr [8]byte
	copy(hdr[0:4], syncIDDATA)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	sendStream.Write(hdr[:])
	sendStream.Write(payload)
	copy(hdr[0:4], syncIDDONE)
	binary.LittleEndian.PutUint32(hdr[4:8], 1700000000)
	sendStream.Write(hdr[:])

	var sendResp bytes.Buffer
	if err := handleSyncSend(&sendStream, &sendResp, dst+",33188"); err != nil {
		t.Fatalf("handleSyncSend: %v", err)
	}
	if sendResp.Len() != 8 || string(sendResp.Bytes()[0:4]) != syncIDOKAY {
		t.Fatalf("unexpected SEND response: %x", sendResp.Bytes())
	}

	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("stat written file: %v", err)
	}
	var statResp bytes.Buffer
	if err := writeSyncStat(&statResp, syncIDSTAT, fi, nil); err != nil {
		t.Fatalf("writeSyncStat: %v", err)
	}
	if statResp.Len() != 16 || string(statResp.Bytes()[0:4]) != syncIDSTAT {
		t.Fatalf("unexpected STAT response: %x", statResp.Bytes())
	}
	gotSize := binary.LittleEndian.Uint32(statResp.Bytes()[8:12])
	if int(gotSize) != len(payload) {
		t.Fatalf("expected size %d, got %d", len(payload), gotSize)
	}

	var recvResp bytes.Buffer
	if err := handleSyncRecv(&recvResp, dst); err != nil {
		t.Fatalf("handleSyncRecv: %v", err)
	}
	raw := recvResp.Bytes()
	if len(raw) != 8+len(payload)+8 {
		t.Fatalf("unexpected RECV frame size: %d", len(raw))
	}
	if string(raw[0:4]) != syncIDDATA {
		t.Fatalf("expected DATA header, got %q", string(raw[0:4]))
	}
	if !bytes.Equal(raw[8:8+len(payload)], payload) {
		t.Fatalf("RECV payload mismatch")
	}
	if string(raw[8+len(payload):8+len(payload)+4]) != syncIDDONE {
		t.Fatalf("expected trailing DONE frame")
	}
}

func TestParseServiceSpecSupportsSyncAndForwards(t *testing.T) {
	cases := []struct {
		in   string
		kind string
		ok   bool
	}{
		{"sync:", "sync", true},
		{"tcp:8080", "forward", true},
		{"tcp:127.0.0.1:9222", "forward", true},
		{"localabstract:chrome_devtools_remote", "forward", true},
		{"localfilesystem:/data/local/tmp/test.sock", "forward", true},
		{"shell:id", "shell_v1", true},
	}
	for _, tc := range cases {
		kind, _, _, _, ok := parseServiceSpec(tc.in)
		if ok != tc.ok || kind != tc.kind {
			t.Fatalf("parseServiceSpec(%q) = (%q, %v), want (%q, %v)", tc.in, kind, ok, tc.kind, tc.ok)
		}
	}
}
