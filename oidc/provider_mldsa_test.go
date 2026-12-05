// Copyright IBM Corp. 2026
// SPDX-License-Identifier: MPL-2.0

package oidc

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProvider_MLDSA(t *testing.T) {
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
			const clientID = "mldsa-test-client"
			const clientSecret = "mldsa-test-secret"
			const redirect = "https://client.example/callback"
			const keyID = "mldsa-test-key"
			const authCode = "mldsa-test-code"
			ctx := context.Background()
			now := time.Now().Truncate(time.Second)
			nowFunc := func() time.Time { return now }
			privateKey, err := mldsa.GenerateKey(algorithm.params)
			require.NoError(t, err)
			tp := StartTestProvider(t)
			tp.SetSigningKeys(privateKey, privateKey.Public(), algorithm.alg, keyID)
			tp.SetClientCreds(clientID, clientSecret)
			tp.SetAllowedRedirectURIs([]string{redirect})
			tp.SetExpectedAuthCode(authCode)
			tp.SetNowFunc(nowFunc)
			request, err := NewRequest(time.Minute, redirect, WithNow(nowFunc))
			require.NoError(t, err)
			tp.SetExpectedAuthNonce(request.Nonce())

			newProvider := func(t *testing.T, algorithms []Alg, transport http.RoundTripper) *Provider {
				t.Helper()
				config, err := NewConfig(tp.Addr(), clientID, clientSecret, algorithms,
					[]string{redirect}, WithRoundTripper(transport), WithNow(nowFunc))
				require.NoError(t, err)
				provider, err := NewProvider(config)
				require.NoError(t, err)
				t.Cleanup(provider.Done)
				return provider
			}
			transport := tp.HTTPClient().Transport
			provider := newProvider(t, []Alg{algorithm.alg}, transport)
			t.Run("VerifyIDToken", func(t *testing.T) {
				claims := map[string]interface{}{
					"iss":   tp.Addr(),
					"sub":   "alice@example.com",
					"aud":   []string{clientID},
					"iat":   now.Add(-time.Minute).Unix(),
					"nbf":   now.Add(-time.Minute).Unix(),
					"exp":   now.Add(time.Minute).Unix(),
					"nonce": request.Nonce(),
				}
				token := IDToken(TestSignJWT(t, privateKey, string(algorithm.alg), claims, []byte(keyID)))
				got, err := provider.VerifyIDToken(ctx, token, request)
				require.NoError(t, err)
				require.Equal(t, "alice@example.com", got["sub"])

				claims["nonce"] = "wrong-nonce"
				wrongNonce := IDToken(TestSignJWT(t, privateKey, string(algorithm.alg), claims, []byte(keyID)))
				_, err = provider.VerifyIDToken(ctx, wrongNonce, request)
				require.ErrorIs(t, err, ErrInvalidNonce)

				restricted := newProvider(t, []Alg{RS256}, transport)
				_, err = restricted.VerifyIDToken(ctx, token, request)
				require.ErrorIs(t, err, ErrUnsupportedAlg)
			})

			for _, test := range []struct {
				name         string
				changedClaim string
				wantErr      error
			}{
				{name: "valid"},
				{name: "invalid at_hash", changedClaim: "at_hash", wantErr: ErrInvalidAtHash},
				{name: "invalid c_hash", changedClaim: "c_hash", wantErr: ErrInvalidCodeHash},
				{name: "invalid nonce", changedClaim: "nonce", wantErr: ErrInvalidNonce},
			} {
				t.Run("Exchange/"+test.name, func(t *testing.T) {
					// Re-sign the altered ID token so failures exercise claim
					// validation after successful ML-DSA signature verification.
					responseTransport := testRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
						response, err := transport.RoundTrip(req)
						if err != nil || req.URL.Path != "/token" || test.changedClaim == "" {
							return response, err
						}
						defer response.Body.Close()
						var tokens map[string]interface{}
						if err := json.NewDecoder(response.Body).Decode(&tokens); err != nil {
							return nil, err
						}
						var claims map[string]interface{}
						if err := IDToken(tokens["id_token"].(string)).Claims(&claims); err != nil {
							return nil, err
						}
						changed := maps.Clone(claims)
						changed[test.changedClaim] = "incorrect-value"
						tokens["id_token"] = TestSignJWT(t, privateKey, string(algorithm.alg), changed, []byte(keyID))
						body, err := json.Marshal(tokens)
						if err != nil {
							return nil, err
						}
						response.Body = io.NopCloser(bytes.NewReader(body))
						response.ContentLength = int64(len(body))
						response.Header.Del("Content-Length")
						return response, nil
					})
					provider := newProvider(t, []Alg{algorithm.alg}, responseTransport)
					token, err := provider.Exchange(ctx, request, request.State(), authCode)
					if test.wantErr != nil {
						require.ErrorIs(t, err, test.wantErr)
						require.Nil(t, token)
						return
					}
					require.NoError(t, err)
					require.True(t, token.Valid())
					require.NotEmpty(t, token.AccessToken())
					var claims map[string]interface{}
					require.NoError(t, token.IDToken().Claims(&claims))
					require.NotEmpty(t, claims["at_hash"])
					require.NotEmpty(t, claims["c_hash"])
					require.Equal(t, request.Nonce(), claims["nonce"])
				})
			}
		})
	}
}
