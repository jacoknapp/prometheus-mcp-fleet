// Copyright The prometheus-mcp-fleet Authors.
// SPDX-License-Identifier: Apache-2.0

package certproof

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"
)

// ConfirmRenewProtocolVersion separates installation acknowledgements from
// requests to issue another certificate and from tunnel handshakes.
const ConfirmRenewProtocolVersion = "renew-confirm-v1"

// CertificateBinding binds the confirmation to the exact replacement leaf,
// including its predecessor, even when another leaf has the same public key.
func CertificateBinding(leafDER []byte) []byte {
	sum := sha256.Sum256(leafDER)
	return sum[:]
}

// Go's pkix.Extension represents OID arcs as ints. The 8x16-bit UUID encoding
// fits on every platform, unlike the single 128-bit arc under 2.25.
// UUID 513b9de3-7661-448e-945f-22da33b38cdd, Waterjuice 8x16 layout:
// https://github.com/danielmarschall/uuid_mac_utils/blob/master/includes/uuid_utils.inc.php
var predecessorOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 54392, 3, 20795, 40419, 30305, 17550, 37983, 8922, 13235, 36061}

type predecessor struct {
	Serial   *big.Int
	NotAfter time.Time `asn1:"generalized"`
}

// PredecessorExtension records the verified credential used for issuance in a
// noncritical extension. Older clients can verify and install the replacement.
func PredecessorExtension(previous *x509.Certificate) (pkix.Extension, error) {
	if previous == nil || previous.SerialNumber == nil || previous.SerialNumber.Sign() <= 0 || previous.NotAfter.IsZero() {
		return pkix.Extension{}, errors.New("invalid predecessor serial or expiry")
	}
	value, err := asn1.Marshal(predecessor{previous.SerialNumber, previous.NotAfter.UTC()})
	return pkix.Extension{Id: predecessorOID, Value: value}, err
}

// RenewalPredecessor extracts the predecessor's canonical serial and expiry.
// Callers making a trust decision must first verify the enclosing certificate.
func RenewalPredecessor(leaf *x509.Certificate) (string, time.Time, bool) {
	if leaf != nil {
		for _, ext := range leaf.Extensions {
			if !ext.Id.Equal(predecessorOID) {
				continue
			}
			var record predecessor
			rest, err := asn1.Unmarshal(ext.Value, &record)
			if err == nil && len(rest) == 0 && record.Serial.Sign() > 0 && !record.NotAfter.IsZero() {
				return record.Serial.Text(16), record.NotAfter, true
			}
			break
		}
	}
	return "", time.Time{}, false
}
