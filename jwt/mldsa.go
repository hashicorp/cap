// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: MPL-2.0

//go:build go1.27

package jwt

import "crypto/mldsa"

// The ML-DSA algorithms are registered here, not in the supportedAlgorithms
// literal, because crypto/mldsa and go-jose ML-DSA support need Go 1.27.
func init() {
	for _, alg := range []Alg{MLDSA44, MLDSA65, MLDSA87} {
		supportedAlgorithms[alg] = true
	}
}

func isMLDSAPublicKey(key any) bool {
	_, ok := key.(*mldsa.PublicKey)
	return ok
}
