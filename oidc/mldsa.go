// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: MPL-2.0

//go:build go1.27

package oidc

// The ML-DSA algorithms are registered here, not in the supportedAlgorithms
// literal, because go-jose and go-oidc support ML-DSA only with Go 1.27.
func init() {
	for _, alg := range []Alg{MLDSA44, MLDSA65, MLDSA87} {
		supportedAlgorithms[alg] = true
	}
}
