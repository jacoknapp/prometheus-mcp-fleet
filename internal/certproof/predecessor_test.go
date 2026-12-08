// Copyright The prometheus-mcp-fleet Authors.
// SPDX-License-Identifier: Apache-2.0

package certproof

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

func TestRenewalPredecessor(t *testing.T) {
	t.Parallel()
	previous := &x509.Certificate{SerialNumber: big.NewInt(0xab), NotAfter: time.Unix(123456789, 0).UTC()}
	ext, err := PredecessorExtension(previous)
	if err != nil || ext.Critical {
		t.Fatalf("extension critical=%v, error=%v", ext.Critical, err)
	}
	leaf := &x509.Certificate{Extensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3}}, ext}}
	if serial, expiry, ok := RenewalPredecessor(leaf); !ok || serial != "ab" || !expiry.Equal(previous.NotAfter) {
		t.Fatalf("got (%s, %v, %v)", serial, expiry, ok)
	}
	for _, data := range [][]byte{nil, append(append([]byte(nil), ext.Value...), 0)} {
		leaf.Extensions[1].Value = data
		if _, _, ok := RenewalPredecessor(leaf); ok {
			t.Fatalf("accepted malformed extension %x", data)
		}
	}
	if _, _, ok := RenewalPredecessor(nil); ok {
		t.Fatal("nil leaf had a predecessor")
	}
	if _, err := PredecessorExtension(nil); err == nil {
		t.Fatal("encoded a missing predecessor")
	}
}

func TestConfirmationBinding(t *testing.T) {
	t.Parallel()
	leafDER := []byte("fixture leaf")
	expected := sha256.Sum256(leafDER)
	if !bytes.Equal(CertificateBinding(leafDER), expected[:]) {
		t.Fatal("certificate binding does not match the SHA-256 of the leaf DER")
	}
}
