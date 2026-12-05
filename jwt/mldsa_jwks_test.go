// Copyright IBM Corp. 2026
// SPDX-License-Identifier: MPL-2.0

package jwt

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/cap/oidc"
	"github.com/stretchr/testify/require"
)

func TestValidator_MLDSARemoteJWKS(t *testing.T) {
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
			wrongKey, err := mldsa.GenerateKey(algorithm.params)
			require.NoError(t, err)

			tp := oidc.StartTestProvider(t)
			tp.SetSigningKeys(privateKey, privateKey.Public(), oidc.Alg(algorithm.alg), testKeyID)
			ctx := context.Background()
			now := time.Unix(1800000000, 0)
			claims := map[string]interface{}{
				"iss": tp.Addr(),
				"sub": "alice@example.com",
				"aud": []string{"cap-tests"},
				"iat": now.Add(-time.Minute).Unix(),
				"nbf": now.Add(-time.Minute).Unix(),
				"exp": now.Add(time.Hour).Unix(),
			}
			expected := Expected{
				Issuer:            tp.Addr(),
				Subject:           "alice@example.com",
				Audiences:         []string{"cap-tests"},
				SigningAlgorithms: []Alg{algorithm.alg},
				Now:               func() time.Time { return now },
			}
			token := oidc.TestSignJWT(t, privateKey, string(algorithm.alg), claims, []byte(testKeyID))
			parts := strings.Split(token, ".")
			require.Len(t, parts, 3)
			signature, err := base64.RawURLEncoding.DecodeString(parts[2])
			require.NoError(t, err)
			require.NotEmpty(t, signature)
			signature[0] ^= 1
			parts[2] = base64.RawURLEncoding.EncodeToString(signature)

			disallowed := expected
			disallowed.SigningAlgorithms = []Alg{RS256}
			sources := []struct {
				name string
				new  func() (KeySet, error)
			}{
				{"JWKS URL", func() (KeySet, error) {
					return NewJSONWebKeySet(ctx, tp.Addr()+wellKnownJWKS, tp.CACert())
				}},
				{"OIDC discovery", func() (KeySet, error) {
					return NewOIDCDiscoveryKeySet(ctx, tp.Addr(), tp.CACert())
				}},
			}
			for _, source := range sources {
				t.Run(source.name, func(t *testing.T) {
					keySet, err := source.new()
					require.NoError(t, err)
					validator, err := NewValidator(keySet)
					require.NoError(t, err)
					tests := []struct {
						name          string
						token         string
						expected      Expected
						errorContains string
					}{
						{"valid", token, expected, ""},
						{"wrong key", oidc.TestSignJWT(t, wrongKey, string(algorithm.alg), claims, []byte(testKeyID)), expected, "error verifying token signature"},
						{"unknown kid", oidc.TestSignJWT(t, privateKey, string(algorithm.alg), claims, []byte("unknown-key")), expected, "error verifying token signature"},
						{"modified signature", strings.Join(parts, "."), expected, "error verifying token signature"},
						{"disallowed algorithm", token, disallowed, "token signed with unexpected algorithm"},
					}
					for _, test := range tests {
						t.Run(test.name, func(t *testing.T) {
							got, err := validator.Validate(ctx, test.token, test.expected)
							if test.errorContains != "" {
								require.ErrorContains(t, err, test.errorContains)
								require.Nil(t, got)
								return
							}
							require.NoError(t, err)
							require.Equal(t, tp.Addr(), got["iss"])
							require.Equal(t, "alice@example.com", got["sub"])
						})
					}
				})
			}
		})
	}
}
