// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: MPL-2.0

//go:build go1.27

package oidc

import (
	"context"
	"crypto/mldsa"
	"errors"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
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

func TestMLDSA_Config_Validate(t *testing.T) {
	t.Parallel()
	for _, alg := range mldsaTestAlgs {
		t.Run(string(alg), func(t *testing.T) {
			require := require.New(t)
			c, err := NewConfig(
				"https://example.com/",
				"client-id",
				"client-secret",
				[]Alg{RS256, alg},
				[]string{"https://redirect"},
			)
			require.NoError(err)
			require.NoError(c.Validate())
		})
	}
}

func TestMLDSA_Provider(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clientID := "test-client-id"
	clientSecret := "test-client-secret"
	redirect := "https://test-redirect"

	for _, alg := range mldsaTestAlgs {
		t.Run(string(alg), func(t *testing.T) {
			tp := StartTestProvider(t)
			tp.SetAllowedRedirectURIs([]string{redirect})
			priv := mldsaTestKey(t, alg)
			keyID := "valid-" + string(alg)
			tp.SetSigningKeys(priv, priv.Public(), alg, keyID)

			p := testNewProvider(t, clientID, clientSecret, redirect, tp)
			require.Equal(t, []Alg{alg}, p.config.SupportedSigningAlgs)

			request, err := NewRequest(1*time.Minute, redirect)
			require.NoError(t, err)
			claims := map[string]interface{}{
				"iss":   tp.Addr(),
				"sub":   "alice@bob.com",
				"aud":   []string{clientID},
				"nbf":   float64(time.Now().Unix()),
				"iat":   float64(time.Now().Unix()),
				"exp":   float64(time.Now().Add(1 * time.Minute).Unix()),
				"nonce": request.Nonce(),
			}

			t.Run("discovery", func(t *testing.T) {
				require := require.New(t)
				info, err := p.DiscoveryInfo(ctx)
				require.NoError(err)
				require.Equal([]string{string(alg)}, info.IdTokenSigningAlgsSupported)
			})
			t.Run("VerifyIDToken", func(t *testing.T) {
				require := require.New(t)
				idToken := IDToken(TestSignJWT(t, priv, string(alg), claims, []byte(keyID)))
				got, err := p.VerifyIDToken(ctx, idToken, request)
				require.NoError(err)
				require.Equal("alice@bob.com", got["sub"])
			})
			t.Run("VerifyIDToken-unrelated-key", func(t *testing.T) {
				assert, require := assert.New(t), require.New(t)
				idToken := IDToken(TestSignJWT(t, mldsaTestKey(t, alg), string(alg), claims, []byte(keyID)))
				_, err := p.VerifyIDToken(ctx, idToken, request)
				require.Error(err)
				assert.Truef(errors.Is(err, ErrInvalidSignature), "wanted \"%s\" but got \"%s\"", ErrInvalidSignature, err)
			})
			t.Run("VerifyIDToken-unsupported-alg", func(t *testing.T) {
				other := MLDSA87
				if alg == MLDSA87 {
					other = MLDSA44
				}
				idToken := IDToken(TestSignJWT(t, priv, string(alg), claims, []byte(keyID)))
				for _, supported := range [][]Alg{
					{RS256, RS384, RS512, ES256, ES384, ES512, PS256, PS384, PS512, EdDSA},
					{other},
				} {
					assert, require := assert.New(t), require.New(t)
					p := testNewProvider(t, clientID, clientSecret, redirect, tp)
					p.config.SupportedSigningAlgs = supported
					_, err := p.VerifyIDToken(ctx, idToken, request)
					require.Error(err)
					assert.Truef(errors.Is(err, ErrUnsupportedAlg), "wanted \"%s\" but got \"%s\"", ErrUnsupportedAlg, err)
				}
			})
			t.Run("Exchange", func(t *testing.T) {
				assert, require := assert.New(t), require.New(t)
				const authCode = "test-code"
				exchangeRequest, err := NewRequest(10*time.Second, redirect)
				require.NoError(err)
				tp.SetExpectedAuthCode(authCode)
				tp.SetExpectedAuthNonce(exchangeRequest.Nonce())

				tk, err := p.Exchange(ctx, exchangeRequest, exchangeRequest.State(), authCode)
				require.NoError(err)
				require.NotEmpty(tk.IDToken())
				require.NotEmpty(tk.AccessToken())

				jws, err := jose.ParseSignedCompact(string(tk.IDToken()), []jose.SignatureAlgorithm{jose.SignatureAlgorithm(alg)})
				require.NoError(err)
				require.Equal(string(alg), jws.Signatures[0].Header.Algorithm)
				var idClaims map[string]interface{}
				require.NoError(tk.IDToken().Claims(&idClaims))
				require.Contains(idClaims, "at_hash")
				require.Contains(idClaims, "c_hash")

				verified, err := tk.IDToken().VerifyAccessToken(tk.AccessToken())
				require.NoError(err)
				assert.Falsef(verified, "should not have been verified.")
				verified, err = tk.IDToken().VerifyAuthorizationCode(authCode)
				require.NoError(err)
				assert.Falsef(verified, "should not have been verified.")
			})
		})
	}
}

func TestMLDSA_IDToken_VerifyHashClaims(t *testing.T) {
	t.Parallel()
	const (
		accessToken = "test-access-token"
		code        = "test-code"
	)
	for _, alg := range mldsaTestAlgs {
		t.Run(string(alg), func(t *testing.T) {
			assert, require := assert.New(t), require.New(t)
			claims := map[string]interface{}{
				"iss":     "https://example.com/",
				"iat":     float64(time.Now().Unix()),
				"exp":     float64(time.Now().Add(10 * time.Minute).Unix()),
				"aud":     []string{"www.example.com"},
				"sub":     "alice@example.com",
				"at_hash": testHash(t, alg, accessToken),
				"c_hash":  testHash(t, alg, code),
			}
			tk := IDToken(TestSignJWT(t, mldsaTestKey(t, alg), string(alg), claims, nil))

			verified, err := tk.VerifyAccessToken(accessToken)
			require.NoError(err)
			assert.Falsef(verified, "should not have been verified.")

			verified, err = tk.VerifyAuthorizationCode(code)
			require.NoError(err)
			assert.Falsef(verified, "should not have been verified.")
		})
	}
}
