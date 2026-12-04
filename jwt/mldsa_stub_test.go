// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: MPL-2.0

//go:build !go1.27

package jwt

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/hashicorp/cap/oidc"
	"github.com/stretchr/testify/require"
)

func TestMLDSA_Unsupported(t *testing.T) {
	keySet, err := NewStaticKeySet([]crypto.PublicKey{priv.Public()})
	require.NoError(t, err)
	v, err := NewValidator(keySet)
	require.NoError(t, err)
	token := oidc.TestSignJWT(t, priv, string(RS256), testJWTClaims(t), []byte(testKeyID))

	for _, alg := range []Alg{MLDSA44, MLDSA65, MLDSA87} {
		t.Run(string(alg), func(t *testing.T) {
			wantErr := fmt.Sprintf("unsupported signing algorithm %q", alg)
			require.EqualError(t, SupportedSigningAlgorithm(alg), wantErr)

			got, err := v.Validate(context.Background(), token, Expected{SigningAlgorithms: []Alg{alg}})
			require.EqualError(t, err, "invalid algorithm (alg) header parameter: "+wantErr)
			require.Nil(t, got)
		})
	}

	t.Run("ParsePublicKeyPEM rejects ML-DSA key", func(t *testing.T) {
		got, err := ParsePublicKeyPEM([]byte(mldsaFixturePEM))
		require.Error(t, err)
		require.Nil(t, got)
	})

	t.Run("Validate rejects ML-DSA token", func(t *testing.T) {
		payload, err := json.Marshal(testJWTClaims(t))
		require.NoError(t, err)
		mldsaToken := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ML-DSA-44","typ":"JWT"}`)) + "." +
			base64.RawURLEncoding.EncodeToString(payload) + "." +
			base64.RawURLEncoding.EncodeToString([]byte("dummy-signature"))

		got, err := v.Validate(context.Background(), mldsaToken, mldsaTestExpected(MLDSA44))
		require.ErrorContains(t, err, "error verifying token signature")
		require.Nil(t, got)
	})
}
