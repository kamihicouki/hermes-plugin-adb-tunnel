// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

// Pure-Go BoringSSL-compatible SPAKE2 (Ed25519) & AES-128-GCM pairing cipher for Android 11+ Wireless Debugging.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
)

const (
	adbPairClientName = "adb pair client\x00"
	adbPairServerName = "adb pair server\x00"
	adbHkdfInfo       = "adb pairing_auth aes-128-gcm key"

	// BoringSSL spake25519 M and N compressed curve points.
	boringSSLPointMHex = "5ada7e4bf6ddd9adb6626d32131c6b5c51a1e347a3478f53cfcf441b88eed12e"
	boringSSLPointNHex = "10e3df0ae37d8e7a99b5fe74b44672103dbddcbd06af680d71329a11693bc778"
)

type edPoint struct {
	x *big.Int
	y *big.Int
}

var (
	edP     *big.Int
	edD     *big.Int
	edL     *big.Int
	edSqrtM *big.Int
	edBase  edPoint
	edM     edPoint
	edN     edPoint
)

func init() {
	// p = 2^255 - 19
	edP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

	// d = -121665 * inv(121666) mod p
	inv121666 := new(big.Int).ModInverse(big.NewInt(121666), edP)
	edD = new(big.Int).Mul(big.NewInt(pMinus(121665)), inv121666)
	edD.Mod(edD, edP)
	edD = new(big.Int).Sub(edP, new(big.Int).Mod(new(big.Int).Mul(big.NewInt(121665), inv121666), edP))
	edD.Mod(edD, edP)

	// sqrt(-1) mod p = 2^((p-1)/4) mod p
	expSqrtM := new(big.Int).Rsh(new(big.Int).Sub(edP, big.NewInt(1)), 2)
	edSqrtM = new(big.Int).Exp(big.NewInt(2), expSqrtM, edP)

	// L = 2^252 + 27742317777372353535851937790883648493
	deltaL, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
	edL = new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 252), deltaL)

	// Base point B: y = 4/5 mod p, x positive (even)
	by := new(big.Int).Mul(big.NewInt(4), new(big.Int).ModInverse(big.NewInt(5), edP))
	by.Mod(by, edP)
	var bEnc [32]byte
	fillBytesLE(bEnc[:], by)
	var err error
	edBase, err = edDecompress(bEnc[:])
	if err != nil {
		panic(err)
	}

	mRaw, _ := hex.DecodeString(boringSSLPointMHex)
	edM, err = edDecompress(mRaw)
	if err != nil {
		panic(err)
	}
	nRaw, _ := hex.DecodeString(boringSSLPointNHex)
	edN, err = edDecompress(nRaw)
	if err != nil {
		panic(err)
	}
}

func pMinus(v int64) int64 { return v }

func fromBytesLE(b []byte) *big.Int {
	rev := make([]byte, len(b))
	for i := range b {
		rev[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(rev)
}

func fillBytesLE(dst []byte, v *big.Int) {
	for i := range dst {
		dst[i] = 0
	}
	be := v.Bytes()
	for i := 0; i < len(be) && i < len(dst); i++ {
		dst[i] = be[len(be)-1-i]
	}
}

func edCompress(pt edPoint) [32]byte {
	var out [32]byte
	fillBytesLE(out[:], pt.y)
	if pt.x.Bit(0) == 1 {
		out[31] |= 0x80
	}
	return out
}

func edDecompress(enc []byte) (edPoint, error) {
	if len(enc) != 32 {
		return edPoint{}, errors.New("invalid ed25519 point length")
	}
	var yBuf [32]byte
	copy(yBuf[:], enc)
	sign := (yBuf[31] >> 7) & 1
	yBuf[31] &= 0x7F
	y := fromBytesLE(yBuf[:])
	if y.Cmp(edP) >= 0 {
		return edPoint{}, errors.New("ed25519 y out of range")
	}

	y2 := new(big.Int).Mul(y, y)
	y2.Mod(y2, edP)

	u := new(big.Int).Sub(y2, big.NewInt(1))
	u.Mod(u, edP)

	v := new(big.Int).Mul(edD, y2)
	v.Add(v, big.NewInt(1))
	v.Mod(v, edP)

	vInv := new(big.Int).ModInverse(v, edP)
	if vInv == nil {
		return edPoint{}, errors.New("ed25519 singular point")
	}
	x2 := new(big.Int).Mul(u, vInv)
	x2.Mod(x2, edP)

	// p ≡ 5 (mod 8): candidate root x = x2^((p+3)/8) mod p
	exp := new(big.Int).Rsh(new(big.Int).Add(edP, big.NewInt(3)), 3)
	x := new(big.Int).Exp(x2, exp, edP)

	chk := new(big.Int).Mul(x, x)
	chk.Mod(chk, edP)
	if chk.Cmp(x2) != 0 {
		x.Mul(x, edSqrtM)
		x.Mod(x, edP)
		chk.Mul(x, x)
		chk.Mod(chk, edP)
		if chk.Cmp(x2) != 0 {
			return edPoint{}, errors.New("point not on ed25519 curve")
		}
	}
	if x.Sign() == 0 && sign == 1 {
		return edPoint{}, errors.New("invalid negative zero x")
	}
	if uint(x.Bit(0)) != uint(sign) {
		x.Sub(edP, x)
	}
	return edPoint{x: x, y: y}, nil
}

func edIdentity() edPoint {
	return edPoint{x: big.NewInt(0), y: big.NewInt(1)}
}

func edNeg(p edPoint) edPoint {
	if p.x.Sign() == 0 {
		return edPoint{x: big.NewInt(0), y: new(big.Int).Set(p.y)}
	}
	return edPoint{x: new(big.Int).Sub(edP, p.x), y: new(big.Int).Set(p.y)}
}

func edAdd(p1, p2 edPoint) edPoint {
	x1y2 := new(big.Int).Mul(p1.x, p2.y)
	y1x2 := new(big.Int).Mul(p1.y, p2.x)
	y1y2 := new(big.Int).Mul(p1.y, p2.y)
	x1x2 := new(big.Int).Mul(p1.x, p2.x)

	dxxyy := new(big.Int).Mul(edD, x1x2)
	dxxyy.Mod(dxxyy, edP)
	dxxyy.Mul(dxxyy, y1y2)
	dxxyy.Mod(dxxyy, edP)

	numX := new(big.Int).Add(x1y2, y1x2)
	numX.Mod(numX, edP)
	denX := new(big.Int).Add(big.NewInt(1), dxxyy)
	denX.Mod(denX, edP)

	numY := new(big.Int).Add(y1y2, x1x2) // -x1*x2*(-1) = +x1*x2 on twisted Edwards a=-1
	numY.Mod(numY, edP)
	denY := new(big.Int).Sub(big.NewInt(1), dxxyy)
	denY.Mod(denY, edP)

	x3 := new(big.Int).Mul(numX, new(big.Int).ModInverse(denX, edP))
	x3.Mod(x3, edP)
	y3 := new(big.Int).Mul(numY, new(big.Int).ModInverse(denY, edP))
	y3.Mod(y3, edP)
	return edPoint{x: x3, y: y3}
}

func edScalarMult(p edPoint, scalar *big.Int) edPoint {
	res := edIdentity()
	addend := p
	for i := 0; i < scalar.BitLen(); i++ {
		if scalar.Bit(i) == 1 {
			res = edAdd(res, addend)
		}
		addend = edAdd(addend, addend)
	}
	return res
}

type spake2Role int

const (
	spake2RoleAlice spake2Role = 0 // ADB client ("adb pair client")
	spake2RoleBob   spake2Role = 1 // ADB server ("adb pair server")
)

type spake2Ctx struct {
	role      spake2Role
	myName    []byte
	theirName []byte
	priv      *big.Int
	pwScalar  *big.Int
	pwHash    [64]byte
	myMsg     [32]byte
}

func newSpake2Ctx(role spake2Role, myName, theirName string) *spake2Ctx {
	return &spake2Ctx{
		role:      role,
		myName:    []byte(myName),
		theirName: []byte(theirName),
	}
}

func (c *spake2Ctx) generateMsg(password []byte) ([32]byte, error) {
	var randBuf [64]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return [32]byte{}, err
	}
	priv := fromBytesLE(randBuf[:])
	priv.Mod(priv, edL)
	priv.Lsh(priv, 3) // Multiply by cofactor 8 per BoringSSL SPAKE2_generate_msg
	c.priv = priv

	c.pwHash = sha512.Sum512(password)
	w := fromBytesLE(c.pwHash[:])
	w.Mod(w, edL)
	// BoringSSL password scalar hack: clear bottom 3 bits while preserving w mod L.
	lShift := new(big.Int).Set(edL)
	for bit := 0; bit < 3; bit++ {
		if w.Bit(bit) == 1 {
			w.Add(w, lShift)
		}
		lShift.Lsh(lShift, 1)
	}
	c.pwScalar = w

	pub := edScalarMult(edBase, priv)
	maskBase := edM
	if c.role == spake2RoleBob {
		maskBase = edN
	}
	mask := edScalarMult(maskBase, w)
	c.myMsg = edCompress(edAdd(pub, mask))
	return c.myMsg, nil
}

func (c *spake2Ctx) processMsg(theirMsg []byte) ([]byte, error) {
	if len(theirMsg) != 32 {
		return nil, errors.New("spake2 peer message must be 32 bytes")
	}
	q, err := edDecompress(theirMsg)
	if err != nil {
		return nil, err
	}
	unmaskBase := edN
	if c.role == spake2RoleBob {
		unmaskBase = edM
	}
	unmasked := edAdd(q, edNeg(edScalarMult(unmaskBase, c.pwScalar)))
	sharedPt := edScalarMult(unmasked, c.priv)
	if sharedPt.x.Sign() == 0 && sharedPt.y.Cmp(big.NewInt(1)) == 0 {
		return nil, errors.New("spake2 small-order peer point")
	}
	sharedBytes := edCompress(sharedPt)

	h := sha512.New()
	writeTranscript := func(item []byte) {
		var lenBuf [8]byte
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(item)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(item)
	}

	if c.role == spake2RoleAlice {
		writeTranscript(c.myName)
		writeTranscript(c.theirName)
		writeTranscript(c.myMsg[:])
		writeTranscript(theirMsg)
	} else {
		writeTranscript(c.theirName)
		writeTranscript(c.myName)
		writeTranscript(theirMsg)
		writeTranscript(c.myMsg[:])
	}
	writeTranscript(sharedBytes[:])
	writeTranscript(c.pwHash[:])
	return h.Sum(nil), nil
}

func hkdfSHA256(secret, info []byte, outLen int) []byte {
	zeroSalt := make([]byte, sha256.Size)
	prkMac := hmac.New(sha256.New, zeroSalt)
	_, _ = prkMac.Write(secret)
	prk := prkMac.Sum(nil)

	out := make([]byte, 0, outLen)
	var prev []byte
	var ctr byte = 1
	for len(out) < outLen {
		m := hmac.New(sha256.New, prk)
		_, _ = m.Write(prev)
		_, _ = m.Write(info)
		_, _ = m.Write([]byte{ctr})
		prev = m.Sum(nil)
		out = append(out, prev...)
		ctr++
	}
	return out[:outLen]
}

type adbPairingCipher struct {
	aead   cipher.AEAD
	encSeq uint64
	decSeq uint64
}

func newAdbPairingCipher(spakeSharedKey []byte) (*adbPairingCipher, error) {
	if len(spakeSharedKey) == 0 {
		return nil, errors.New("empty spake2 shared key")
	}
	aesKey := hkdfSHA256(spakeSharedKey, []byte(adbHkdfInfo), 16)
	blk, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return &adbPairingCipher{aead: aead}, nil
}

func (c *adbPairingCipher) encrypt(plain []byte) []byte {
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[0:8], c.encSeq)
	c.encSeq++
	return c.aead.Seal(nil, nonce[:], plain, nil)
}

func (c *adbPairingCipher) decrypt(ciphertext []byte) ([]byte, error) {
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[0:8], c.decSeq)
	plain, err := c.aead.Open(nil, nonce[:], ciphertext, nil)
	if err != nil {
		return nil, err
	}
	c.decSeq++
	return plain, nil
}
