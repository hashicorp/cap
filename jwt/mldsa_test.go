// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: MPL-2.0

//go:build go1.27

package jwt

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/hashicorp/cap/oidc"
	"github.com/stretchr/testify/require"
)

var mldsaTestAlgs = []Alg{MLDSA44, MLDSA65, MLDSA87}

func mldsaTestKey(t *testing.T, alg Alg) *mldsa.PrivateKey {
	t.Helper()
	params := map[Alg]mldsa.Parameters{
		MLDSA44: mldsa.MLDSA44(),
		MLDSA65: mldsa.MLDSA65(),
		MLDSA87: mldsa.MLDSA87(),
	}[alg]
	priv, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	return priv
}

// mldsaTestOtherAlg returns an ML-DSA alg that differs from alg.
func mldsaTestOtherAlg(alg Alg) Alg {
	if alg == MLDSA87 {
		return MLDSA44
	}
	return MLDSA87
}

// mldsaTestSignJWTWithHeaderAlg puts headerAlg in the header but signs with
// priv. go-jose refuses to sign when headerAlg does not match the parameter
// set of priv, so the compact JWS is built by hand.
func mldsaTestSignJWTWithHeaderAlg(t *testing.T, priv *mldsa.PrivateKey, headerAlg Alg, claims map[string]interface{}) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": string(headerAlg), "typ": "JWT"})
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig, err := priv.Sign(rand.Reader, []byte(signingInput), nil)
	require.NoError(t, err)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestMLDSA_SupportedSigningAlgorithm(t *testing.T) {
	tests := []struct {
		name string
		algs []Alg
	}{
		{name: "ML-DSA-44", algs: []Alg{MLDSA44}},
		{name: "ML-DSA-65", algs: []Alg{MLDSA65}},
		{name: "ML-DSA-87", algs: []Alg{MLDSA87}},
		{name: "ML-DSA with classic algorithms", algs: []Alg{RS256, ES256, EdDSA, MLDSA44, MLDSA65, MLDSA87}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, SupportedSigningAlgorithm(tt.algs...))
		})
	}
}

func TestMLDSA_Validator_StaticKeySet(t *testing.T) {
	const (
		errSignature = "error verifying token signature: no known key successfully validated the token signature"
		errAlg       = "invalid algorithm (alg) header parameter: token signed with unexpected algorithm"
	)
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	esToken := oidc.TestSignJWT(t, ecPriv, string(ES256), testJWTClaims(t), []byte(testKeyID))

	for _, alg := range mldsaTestAlgs {
		t.Run(string(alg), func(t *testing.T) {
			priv := mldsaTestKey(t, alg)
			token := oidc.TestSignJWT(t, priv, string(alg), testJWTClaims(t), []byte(testKeyID))
			otherAlg := mldsaTestOtherAlg(alg)

			tests := []struct {
				name     string
				token    string
				keys     []crypto.PublicKey
				expected Expected
				wantErr  string
			}{
				{
					name:     "valid",
					token:    token,
					keys:     []crypto.PublicKey{priv.Public()},
					expected: mldsaTestExpected(alg),
				},
				{
					name:     "valid hand-built token with matching header alg",
					token:    mldsaTestSignJWTWithHeaderAlg(t, priv, alg, testJWTClaims(t)),
					keys:     []crypto.PublicKey{priv.Public()},
					expected: mldsaTestExpected(alg),
				},
				{
					name:     "valid ML-DSA token with ECDSA and ML-DSA keys",
					token:    token,
					keys:     []crypto.PublicKey{ecPriv.Public(), priv.Public()},
					expected: mldsaTestExpected(ES256, alg),
				},
				{
					name:     "valid ES256 token with ECDSA and ML-DSA keys",
					token:    esToken,
					keys:     []crypto.PublicKey{priv.Public(), ecPriv.Public()},
					expected: mldsaTestExpected(ES256, alg),
				},
				{
					name:     "unrelated ML-DSA key",
					token:    token,
					keys:     []crypto.PublicKey{mldsaTestKey(t, alg).Public()},
					expected: mldsaTestExpected(alg),
					wantErr:  errSignature,
				},
				{
					name:     "header alg does not match the key",
					token:    mldsaTestSignJWTWithHeaderAlg(t, priv, otherAlg, testJWTClaims(t)),
					keys:     []crypto.PublicKey{priv.Public()},
					expected: mldsaTestExpected(MLDSA44, MLDSA65, MLDSA87),
					wantErr:  errSignature,
				},
				{
					name:     "default RS256 algorithm",
					token:    token,
					keys:     []crypto.PublicKey{priv.Public()},
					expected: mldsaTestExpected(),
					wantErr:  errAlg,
				},
				{
					name:     "only classic algorithms",
					token:    token,
					keys:     []crypto.PublicKey{priv.Public()},
					expected: mldsaTestExpected(RS256, RS384, RS512, ES256, ES384, ES512, PS256, PS384, PS512, EdDSA),
					wantErr:  errAlg,
				},
				{
					name:     "other ML-DSA algorithm",
					token:    token,
					keys:     []crypto.PublicKey{priv.Public()},
					expected: mldsaTestExpected(otherAlg),
					wantErr:  errAlg,
				},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					keySet, err := NewStaticKeySet(tt.keys)
					require.NoError(t, err)
					v, err := NewValidator(keySet)
					require.NoError(t, err)

					got, err := v.Validate(context.Background(), tt.token, tt.expected)
					if tt.wantErr != "" {
						require.EqualError(t, err, tt.wantErr)
						require.Nil(t, got)
						return
					}
					require.NoError(t, err)
					require.Equal(t, testJWTClaims(t), got)
				})
			}
		})
	}
}

func TestMLDSA_Validator_RemoteKeySets(t *testing.T) {
	ctx := context.Background()
	tp := oidc.StartTestProvider(t)

	for _, alg := range mldsaTestAlgs {
		t.Run(string(alg), func(t *testing.T) {
			priv := mldsaTestKey(t, alg)
			keyID := string(alg)
			tp.SetSigningKeys(priv, priv.Public(), oidc.Alg(alg), keyID)
			token := oidc.TestSignJWT(t, priv, string(alg), testJWTClaims(t), []byte(keyID))
			unrelatedToken := oidc.TestSignJWT(t, mldsaTestKey(t, alg), string(alg), testJWTClaims(t), []byte(keyID))

			jwksKeySet, err := NewJSONWebKeySet(ctx, tp.Addr()+wellKnownJWKS, tp.CACert())
			require.NoError(t, err)
			discoveryKeySet, err := NewOIDCDiscoveryKeySet(ctx, tp.Addr(), tp.CACert())
			require.NoError(t, err)

			keySets := []struct {
				name   string
				keySet KeySet
			}{
				{name: "JWKS", keySet: jwksKeySet},
				{name: "OIDC discovery", keySet: discoveryKeySet},
			}
			for _, ks := range keySets {
				t.Run(ks.name, func(t *testing.T) {
					got, err := ks.keySet.VerifySignature(ctx, token)
					require.NoError(t, err)
					require.Equal(t, testJWTClaims(t), got)

					v, err := NewValidator(ks.keySet)
					require.NoError(t, err)

					got, err = v.Validate(ctx, token, mldsaTestExpected(alg))
					require.NoError(t, err)
					require.Equal(t, testJWTClaims(t), got)

					got, err = v.Validate(ctx, token, mldsaTestExpected())
					require.EqualError(t, err, "invalid algorithm (alg) header parameter: token signed with unexpected algorithm")
					require.Nil(t, got)

					got, err = v.Validate(ctx, unrelatedToken, mldsaTestExpected(alg))
					require.ErrorContains(t, err, "error verifying token signature")
					require.Nil(t, got)
				})
			}
		})
	}
}

func TestMLDSA_Validator_MixedJWKS(t *testing.T) {
	ctx := context.Background()
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecJWK, err := json.Marshal(jose.JSONWebKey{Key: ecPriv.Public(), KeyID: string(ES256), Algorithm: string(ES256), Use: "sig"})
	require.NoError(t, err)

	tokens := map[Alg]string{
		ES256: oidc.TestSignJWT(t, ecPriv, string(ES256), testJWTClaims(t), []byte(ES256)),
	}
	jwks := []json.RawMessage{ecJWK}
	for _, alg := range mldsaTestAlgs {
		priv := mldsaTestKey(t, alg)
		jwk, err := json.Marshal(jose.JSONWebKey{Key: priv.Public(), KeyID: string(alg), Use: "sig"})
		require.NoError(t, err)
		jwks = append(jwks, jwk)
		tokens[alg] = oidc.TestSignJWT(t, priv, string(alg), testJWTClaims(t), []byte(alg))
	}
	srv := mldsaTestJWKSServer(t, jwks...)

	keySet, err := NewJSONWebKeySet(ctx, srv.URL, "")
	require.NoError(t, err)
	v, err := NewValidator(keySet)
	require.NoError(t, err)

	for _, alg := range append([]Alg{ES256}, mldsaTestAlgs...) {
		t.Run(string(alg), func(t *testing.T) {
			got, err := v.Validate(ctx, tokens[alg], mldsaTestExpected(ES256, MLDSA44, MLDSA65, MLDSA87))
			require.NoError(t, err)
			require.Equal(t, testJWTClaims(t), got)
		})
	}
}

func TestMLDSA_ValidatorWithKeySetSearcher(t *testing.T) {
	ctx := context.Background()
	for _, alg := range mldsaTestAlgs {
		t.Run(string(alg), func(t *testing.T) {
			priv := mldsaTestKey(t, alg)
			keyID := string(alg)
			keySet, err := NewStaticKeySet([]crypto.PublicKey{priv.Public()})
			require.NoError(t, err)
			v, err := NewValidatorWithKeySetSearcher(func(_ context.Context, kid string) (KeySet, error) {
				if kid != keyID {
					return nil, nil
				}
				return keySet, nil
			})
			require.NoError(t, err)
			token := oidc.TestSignJWT(t, priv, string(alg), testJWTClaims(t), []byte(keyID))

			got, err := v.Validate(ctx, token, mldsaTestExpected(alg))
			require.NoError(t, err)
			require.Equal(t, testJWTClaims(t), got)

			got, err = v.Validate(ctx, token, mldsaTestExpected(ES256, mldsaTestOtherAlg(alg)))
			require.EqualError(t, err, "invalid algorithm (alg) header parameter: token signed with unexpected algorithm")
			require.Nil(t, got)
		})
	}
}

func TestMLDSA_ParsePublicKeyPEM(t *testing.T) {
	certPEM := func(t *testing.T, pub crypto.PublicKey, signer crypto.Signer) []byte {
		t.Helper()
		template := x509.Certificate{
			SerialNumber: new(big.Int).SetInt64(123),
		}
		cert, err := x509.CreateCertificate(rand.Reader, &template, &template, pub, signer)
		require.NoError(t, err)
		return pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert,
		})
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	for _, alg := range mldsaTestAlgs {
		t.Run(string(alg), func(t *testing.T) {
			priv := mldsaTestKey(t, alg)
			tests := []struct {
				name string
				pem  []byte
			}{
				{
					name: "parse PKIX ML-DSA public key",
					pem: func() []byte {
						bytes, err := x509.MarshalPKIXPublicKey(priv.Public())
						require.NoError(t, err)
						return pem.EncodeToMemory(&pem.Block{
							Type:  "PUBLIC KEY",
							Bytes: bytes,
						})
					}(),
				},
				{
					name: "parse self-signed x509 certificate ML-DSA public key",
					pem:  certPEM(t, priv.Public(), priv),
				},
				{
					name: "parse ECDSA-signed x509 certificate ML-DSA public key",
					pem:  certPEM(t, priv.Public(), ecPriv),
				},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					got, err := ParsePublicKeyPEM(tt.pem)
					require.NoError(t, err)
					require.IsType(t, &mldsa.PublicKey{}, got)
					require.True(t, priv.PublicKey().Equal(got))
				})
			}
		})
	}

	t.Run("fixture PEM matches fixture JWK", func(t *testing.T) {
		got, err := ParsePublicKeyPEM([]byte(mldsaFixturePEM))
		require.NoError(t, err)
		require.IsType(t, &mldsa.PublicKey{}, got)

		var jwk jose.JSONWebKey
		require.NoError(t, json.Unmarshal([]byte(mldsaFixtureJWK), &jwk))
		require.Equal(t, string(MLDSA44), jwk.Algorithm)
		require.True(t, got.(*mldsa.PublicKey).Equal(jwk.Key))
	})
}
