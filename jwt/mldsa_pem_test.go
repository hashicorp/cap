// Copyright IBM Corp. 2026
// SPDX-License-Identifier: MPL-2.0

package jwt

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"

	"github.com/hashicorp/cap/oidc"
	"github.com/stretchr/testify/require"
)

func TestParsePublicKeyPEM_MLDSA(t *testing.T) {
	algorithms := []struct {
		alg    Alg
		params mldsa.Parameters
	}{
		{MLDSA44, mldsa.MLDSA44()},
		{MLDSA65, mldsa.MLDSA65()},
		{MLDSA87, mldsa.MLDSA87()},
	}
	for _, algorithm := range algorithms {
		t.Run(string(algorithm.alg), func(t *testing.T) {
			privateKey, err := mldsa.GenerateKey(algorithm.params)
			require.NoError(t, err)
			publicDER, err := x509.MarshalPKIXPublicKey(privateKey.Public())
			require.NoError(t, err)
			template := &x509.Certificate{SerialNumber: big.NewInt(1)}
			certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, privateKey.Public(), privateKey)
			require.NoError(t, err)
			for _, block := range []pem.Block{
				{Type: "PUBLIC KEY", Bytes: publicDER},
				{Type: "CERTIFICATE", Bytes: certificateDER},
			} {
				t.Run(block.Type, func(t *testing.T) {
					publicKey, err := ParsePublicKeyPEM(pem.EncodeToMemory(&block))
					require.NoError(t, err)
					require.True(t, privateKey.PublicKey().Equal(publicKey))
					keySet, err := NewStaticKeySet([]crypto.PublicKey{publicKey})
					require.NoError(t, err)
					token := oidc.TestSignJWT(t, privateKey, string(algorithm.alg), map[string]interface{}{"sub": "alice@example.com"}, nil)
					claims, err := keySet.VerifySignature(context.Background(), token)
					require.NoError(t, err)
					require.Equal(t, "alice@example.com", claims["sub"])
				})
			}
		})
	}
}
