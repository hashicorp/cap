// Copyright IBM Corp. 2026
// SPDX-License-Identifier: MPL-2.0

package clientassertion

import (
	"crypto/mldsa"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
)

func TestJWT_MLDSA(t *testing.T) {
	algorithms := []struct {
		alg    MLDSAAlgorithm
		params mldsa.Parameters
	}{
		{MLDSA44, mldsa.MLDSA44()},
		{MLDSA65, mldsa.MLDSA65()},
		{MLDSA87, mldsa.MLDSA87()},
	}
	for _, algorithm := range algorithms {
		t.Run(string(algorithm.alg), func(t *testing.T) {
			key, err := mldsa.GenerateKey(algorithm.params)
			require.NoError(t, err)
			wrongKey, err := mldsa.GenerateKey(algorithm.params)
			require.NoError(t, err)
			now := time.Unix(1800000000, 0)
			assertion, err := NewJWTWithMLDSAKey("test-client", []string{"https://issuer.example/token"}, algorithm.alg, key,
				WithKeyID("test-key"), WithHeaders(map[string]string{"custom": "value"}))
			require.NoError(t, err)
			assertion.now = func() time.Time { return now }
			assertion.genID = func() (string, error) { return "test-assertion-id", nil }
			token, err := assertion.Serialize()
			require.NoError(t, err)
			parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(algorithm.alg)})
			require.NoError(t, err)
			require.Len(t, parsed.Headers, 1)
			require.Equal(t, string(algorithm.alg), parsed.Headers[0].Algorithm)
			require.Equal(t, "test-key", parsed.Headers[0].KeyID)
			require.Equal(t, "JWT", parsed.Headers[0].ExtraHeaders[jose.HeaderType])
			require.Equal(t, "value", parsed.Headers[0].ExtraHeaders["custom"])
			var claims jwt.Claims
			require.NoError(t, parsed.Claims(key.Public(), &claims))
			require.NoError(t, claims.Validate(jwt.Expected{
				Issuer: "test-client", Subject: "test-client",
				AnyAudience: []string{"https://issuer.example/token"},
				ID:          "test-assertion-id", Time: now,
			}))
			require.Equal(t, now.Add(5*time.Minute), claims.Expiry.Time())
			require.Error(t, parsed.Claims(wrongKey.Public(), &jwt.Claims{}))
			parts := strings.Split(token, ".")
			signature, err := base64.RawURLEncoding.DecodeString(parts[2])
			require.NoError(t, err)
			signature[0] ^= 1
			parts[2] = base64.RawURLEncoding.EncodeToString(signature)
			tampered, err := jwt.ParseSigned(strings.Join(parts, "."), []jose.SignatureAlgorithm{jose.SignatureAlgorithm(algorithm.alg)})
			require.NoError(t, err)
			require.Error(t, tampered.Claims(key.Public(), &jwt.Claims{}))

			for _, other := range algorithms {
				if other.alg == algorithm.alg {
					continue
				}
				_, err := NewJWTWithMLDSAKey("test-client", []string{"test-audience"}, other.alg, key)
				require.ErrorIs(t, err, ErrInvalidKeyParameterSet)
			}
		})
	}
}

func TestNewJWTWithMLDSAKey_Validation(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	for _, test := range []struct {
		name     string
		clientID string
		audience []string
		alg      MLDSAAlgorithm
		key      *mldsa.PrivateKey
		opts     []Option
		wantErr  error
	}{
		{name: "missing client", audience: []string{"aud"}, alg: MLDSA44, key: key, wantErr: ErrMissingClientID},
		{name: "missing audience", clientID: "client", alg: MLDSA44, key: key, wantErr: ErrMissingAudience},
		{name: "missing algorithm", clientID: "client", audience: []string{"aud"}, key: key, wantErr: ErrMissingAlgorithm},
		{name: "missing key", clientID: "client", audience: []string{"aud"}, alg: MLDSA44, wantErr: ErrMissingKey},
		{name: "unsupported algorithm", clientID: "client", audience: []string{"aud"}, alg: "RS256", key: key, wantErr: ErrUnsupportedAlgorithm},
		{name: "invalid key ID", clientID: "client", audience: []string{"aud"}, alg: MLDSA44, key: key, opts: []Option{WithKeyID("")}, wantErr: ErrMissingKeyID},
		{name: "invalid headers", clientID: "client", audience: []string{"aud"}, alg: MLDSA44, key: key, opts: []Option{WithHeaders(map[string]string{"kid": "key"})}, wantErr: ErrKidHeader},
	} {
		t.Run(test.name, func(t *testing.T) {
			assertion, err := NewJWTWithMLDSAKey(test.clientID, test.audience, test.alg, test.key, test.opts...)
			require.ErrorIs(t, err, test.wantErr)
			require.Nil(t, assertion)
		})
	}
	require.ErrorIs(t, MLDSA44.Validate(nil), ErrNilPrivateKey)
	assertion, err := NewJWTWithMLDSAKey("", nil, "", nil)
	require.Nil(t, assertion)
	assertJoinedErrs(t, err, []error{ErrMissingClientID, ErrMissingAudience, ErrMissingAlgorithm, ErrMissingKey})
}
