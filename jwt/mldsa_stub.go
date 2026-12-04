// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: MPL-2.0

//go:build !go1.27

package jwt

func isMLDSAPublicKey(_ any) bool {
	return false
}
