// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: MPL-2.0

package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// DefaultLeewaySeconds defines the amount of leeway that's used by default
// for validating the "nbf" (Not Before) and "exp" (Expiration Time) claims.
const DefaultLeewaySeconds = 150

// registeredClaimNames are the JWT registered claim names (see RFC 7519,
// section 4.1) that this package validates by decoding a token's claims into a
// go-jose jwt.Claims struct.
var registeredClaimNames = []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti"}

// KeySetSearcher is an optional callback function that can be used to
// implement dynamic KeySet lookup based on the key ID (kid) from the JWT header.
// If provided to the Validator, it will be called to locate the appropriate KeySet
// for signature verification instead of iterating through a static list of KeySets.
type KeySetSearcher func(ctx context.Context, keyID string) (KeySet, error)

// Validator validates JSON Web Tokens (JWT) by providing signature
// verification and claims set validation. Validator can be configured with either:
//   - One or more KeySets: The validator will attempt to verify the JWT by iterating
//     through the configured KeySets until one succeeds.
//   - A KeySetSearcher callback: The validator will extract the key ID from the JWT header
//     and use the callback to locate the appropriate KeySet for signature verification.
//
// Use NewValidator to create a Validator with KeySets, or NewValidatorWithKeySetSearcher
// to create a Validator with a KeySet searcher callback.
type Validator struct {
	keySets     []KeySet
	keySearcher KeySetSearcher
}

// NewValidator returns a Validator that uses the given KeySet to verify JWT signatures.
func NewValidator(keySets ...KeySet) (*Validator, error) {
	if len(keySets) <= 0 {
		return nil, errors.New("must provide at least one key set")
	}

	for _, keySet := range keySets {
		if keySet == nil {
			return nil, errors.New("keySet must not be nil")
		}
	}

	return &Validator{
		keySets: keySets,
	}, nil
}

// NewValidatorWithKeySetSearcher returns a Validator that uses a KeySetSearcher
// callback to dynamically locate KeySets based on the key ID from the JWT header.
func NewValidatorWithKeySetSearcher(keySetSearcher KeySetSearcher) (*Validator, error) {
	if keySetSearcher == nil {
		return nil, errors.New("keySetSearcher must not be nil")
	}

	return &Validator{
		keySearcher: keySetSearcher,
	}, nil
}

// Expected defines the expected claims values to assert when validating a JWT.
// For claims that involve validation of the JWT with respect to time, leeway
// fields are provided to account for potential clock skew.
type Expected struct {
	// The expected JWT "iss" (issuer) claim value. If empty, validation is skipped.
	Issuer string

	// The expected JWT "sub" (subject) claim value. If empty, validation is skipped.
	Subject string

	// The expected JWT "jti" (JWT ID) claim value. If empty, validation is skipped.
	ID string

	// The list of expected JWT "aud" (audience) claim values to match against.
	// The JWT claim will be considered valid if it matches any of the expected
	// audiences. If empty, validation is skipped.
	Audiences []string

	// SigningAlgorithms provides the list of expected JWS "alg" (algorithm) header
	// parameter values to match against. The JWS header parameter will be considered
	// valid if it matches any of the expected signing algorithms. The following
	// algorithms are supported: RS256, RS384, RS512, ES256, ES384, ES512, PS256,
	// PS384, PS512, EdDSA. When built with Go 1.27 or later, ML-DSA-44, ML-DSA-65
	// and ML-DSA-87 are also supported. If empty, defaults to RS256.
	SigningAlgorithms []Alg

	// NotBeforeLeeway provides the option to set an amount of leeway to use when
	// validating the "nbf" (Not Before) claim. If the duration is zero or not
	// provided, a default leeway of 150 seconds will be used. If the duration is
	// negative, no leeway will be used.
	NotBeforeLeeway time.Duration

	// ExpirationLeeway provides the option to set an amount of leeway to use when
	// validating the "exp" (Expiration Time) claim. If the duration is zero or not
	// provided, a default leeway of 150 seconds will be used. If the duration is
	// negative, no leeway will be used.
	ExpirationLeeway time.Duration

	// ClockSkewLeeway provides the option to set an amount of leeway to use when
	// validating the "nbf" (Not Before), "exp" (Expiration Time), and "iat" (Issued At)
	// claims. If the duration is zero or not provided, a default leeway of 60 seconds
	// will be used. If the duration is negative, no leeway will be used.
	ClockSkewLeeway time.Duration

	// Now provides the option to specify a func for determining what the current time is.
	// The func will be used to provide the current time when validating a JWT with respect to
	// the "nbf" (Not Before), "exp" (Expiration Time), and "iat" (Issued At) claims. If not
	// provided, defaults to returning time.Now().
	Now func() time.Time
}

// Validate validates JWTs of the JWS compact serialization form.
//
// The given JWT is considered valid if:
//  1. Its signature is successfully verified.
//  2. Its claims set and header parameter values match what's given by Expected.
//  3. It's valid with respect to the current time. This means that the current
//     time must be within the times (inclusive) given by the "nbf" (Not Before)
//     and "exp" (Expiration Time) claims and after the time given by the "iat"
//     (Issued At) claim, with configurable leeway. See Expected.Now() for details
//     on how the current time is provided for validation.
func (v *Validator) Validate(ctx context.Context, token string, expected Expected) (map[string]interface{}, error) {
	return v.validateAll(ctx, token, expected, false)
}

// ValidateAllowMissingIatNbfExp validates JWTs of the JWS compact serialization form.
//
// The given JWT is considered valid if:
//  1. Its signature is successfully verified.
//  2. Its claims set and header parameter values match what's given by Expected.
//  3. It's valid with respect to the current time. This means that the current
//     time must be within the times (inclusive) given by the "nbf" (Not Before)
//     and "exp" (Expiration Time) claims and after the time given by the "iat"
//     (Issued At) claim, with configurable leeway, if they are present. If all
//     of "nbf", "exp", and "iat" are missing, then this check is skipped. See
//     Expected.Now() for details on how the current time is provided for
//     validation.
func (v *Validator) ValidateAllowMissingIatNbfExp(ctx context.Context, token string, expected Expected) (map[string]interface{}, error) {
	return v.validateAll(ctx, token, expected, true)
}

func (v *Validator) validateAll(ctx context.Context, token string, expected Expected, allowMissingIatExpNbf bool) (map[string]interface{}, error) {
	var allClaims map[string]interface{}
	var err error

	// Ensure that the token is signed by at least one of the given key sets
	var tokenVerified bool

	if v.keySearcher != nil {
		// Use the KeySetSearcher callback to dynamically locate the appropriate KeySet based on the JWT's kid header
		var jws *jose.JSONWebSignature
		jws, err = jose.ParseSigned(token, joseSignatureAlgorithms())
		if err != nil {
			return nil, fmt.Errorf("error parsing token: %w", err)
		}
		if len(jws.Signatures) == 0 {
			return nil, fmt.Errorf("token must be signed")
		}
		if len(jws.Signatures) > 1 {
			return nil, fmt.Errorf("token with multiple signatures not supported")
		}

		// Extract the kid (key ID) from the JWS header to locate the appropriate KeySet
		keyID := jws.Signatures[0].Header.KeyID
		if keyID == "" {
			return nil, fmt.Errorf("token missing kid header parameter")
		}

		var keySet KeySet
		keySet, err = v.keySearcher(ctx, keyID)
		if err != nil {
			return nil, fmt.Errorf("error searching for key set with kid %s: %w", keyID, err)
		}
		if keySet == nil {
			return nil, fmt.Errorf("no key set found with kid %s", keyID)
		}

		allClaims, err = keySet.VerifySignature(ctx, token)
		if err == nil {
			tokenVerified = true
		}
	} else {
		// Ensure that the token is signed by at least one of the given key sets
		for _, keySet := range v.keySets {
			// First, verify the signature to ensure subsequent validation is against verified claims
			allClaims, err = keySet.VerifySignature(ctx, token)
			if err == nil {
				tokenVerified = true
				break
			}
		}
	}

	if !tokenVerified {
		return nil, fmt.Errorf("error verifying token signature: %w", err)
	}

	// Guard against claims-confusion before trusting the struct-based
	// validation below. The registered claims are validated by decoding
	// allClaims into a jwt.Claims struct, but allClaims (a map) is also what's
	// ultimately returned to the caller. If the token contains a key that isn't
	// byte-identical to a registered claim name but collides with it under case
	// folding (e.g. the Unicode long s "ſub" folding to "sub"), the value
	// validated via the struct can differ from the value the caller reads from
	// the map. Reject such tokens.
	if err := checkRegisteredClaimCollisions(allClaims); err != nil {
		return nil, err
	}

	// Validate the signing algorithm in the JWS header
	if err := validateSigningAlgorithm(token, expected.SigningAlgorithms); err != nil {
		return nil, fmt.Errorf("invalid algorithm (alg) header parameter: %w", err)
	}

	// Unmarshal all claims into the set of public JWT registered claims
	claims := jwt.Claims{}
	allClaimsJSON, err := json.Marshal(allClaims)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(allClaimsJSON, &claims); err != nil {
		return nil, err
	}

	// Validate claims by asserting that they're as expected
	if expected.Issuer != "" && expected.Issuer != claims.Issuer {
		return nil, fmt.Errorf("invalid issuer (iss) claim")
	}
	if expected.Subject != "" && expected.Subject != claims.Subject {
		return nil, fmt.Errorf("invalid subject (sub) claim")
	}
	if expected.ID != "" && expected.ID != claims.ID {
		return nil, fmt.Errorf("invalid ID (jti) claim")
	}
	if err := validateAudience(expected.Audiences, claims.Audience); err != nil {
		return nil, fmt.Errorf("invalid audience (aud) claim: %w", err)
	}

	// At least one of the "nbf" (Not Before), "exp" (Expiration Time), or "iat" (Issued At)
	// claims are required to be set unless allowMissingIatExpNbf is set.
	if claims.IssuedAt == nil && claims.Expiry == nil && claims.NotBefore == nil {
		if allowMissingIatExpNbf {
			return allClaims, nil
		}
		return nil, errors.New("no issued at (iat), not before (nbf), or expiration time (exp) claims in token")
	}

	// If "exp" (Expiration Time) is not set, then set it to the latest of
	// either the "iat" (Issued At) or "nbf" (Not Before) claims plus leeway.
	if claims.Expiry == nil {
		var latestStart jwt.NumericDate
		switch {
		case claims.IssuedAt != nil && claims.NotBefore != nil:
			latestStart = max(*claims.IssuedAt, *claims.NotBefore)
		case claims.IssuedAt != nil:
			latestStart = *claims.IssuedAt
		case claims.NotBefore != nil:
			latestStart = *claims.NotBefore
		}
		leeway := expected.ExpirationLeeway.Seconds()
		if leeway < 0 {
			leeway = 0
		} else if leeway == 0 {
			leeway = DefaultLeewaySeconds
		}
		expiry := jwt.NumericDate(int64(latestStart) + int64(leeway))
		claims.Expiry = &expiry
	}

	// If "nbf" (Not Before) is not set, then set it to the "iat" (Issued At) if set.
	// Otherwise, set it to the "exp" (Expiration Time) minus leeway.
	if claims.NotBefore == nil {
		if claims.IssuedAt != nil {
			claims.NotBefore = claims.IssuedAt
		} else {
			leeway := expected.NotBeforeLeeway.Seconds()
			if expected.NotBeforeLeeway.Seconds() < 0 {
				leeway = 0
			} else if expected.NotBeforeLeeway.Seconds() == 0 {
				leeway = DefaultLeewaySeconds
			}
			notBefore := jwt.NumericDate(int64(*claims.Expiry) - int64(leeway))
			claims.NotBefore = &notBefore
		}
	}

	// Set clock skew leeway to apply when validating all time-related claims
	cksLeeway := expected.ClockSkewLeeway
	if expected.ClockSkewLeeway.Seconds() < 0 {
		cksLeeway = 0
	} else if expected.ClockSkewLeeway.Seconds() == 0 {
		cksLeeway = jwt.DefaultLeeway
	}

	// Validate that the token is not expired with respect to the current time
	now := time.Now()
	if expected.Now != nil {
		now = expected.Now()
	}
	if claims.NotBefore != nil && now.Add(cksLeeway).Before(claims.NotBefore.Time()) {
		return nil, errors.New("invalid not before (nbf) claim: token not yet valid")
	}
	if claims.Expiry != nil && now.Add(-cksLeeway).After(claims.Expiry.Time()) {
		return nil, errors.New("invalid expiration time (exp) claim: token is expired")
	}
	if claims.IssuedAt != nil && now.Add(cksLeeway).Before(claims.IssuedAt.Time()) {
		return nil, errors.New("invalid issued at (iat) claim: token issued in the future")
	}

	return allClaims, nil
}

// checkRegisteredClaimCollisions guards against a claims-confusion that arises
// from the interaction of three encoding/json behaviors:
//
//   - A JWT's claims are decoded into a map[string]interface{}, which only
//     deduplicates keys that match byte-for-byte.
//   - Those claims are then re-marshaled and decoded into a jwt.Claims struct
//     for validation. Struct field matching is case-insensitive under Unicode
//     simple case folding, so a key such as "ſub" (U+017F, LATIN SMALL LETTER
//     LONG S) or "SUB" populates the same field as "sub".
//   - json.Marshal emits object keys sorted by UTF-8 byte value, so a folded
//     variant like "ſub" (0xC5BF) sorts after its ASCII twin "sub" (0x73) and
//     therefore wins when the struct field is populated.
//
// The effect is that the value used for validation (read from the struct) can
// differ from the value returned to the caller (read from the map).
func checkRegisteredClaimCollisions(allClaims map[string]any) error {
	for key := range allClaims {
		for _, name := range registeredClaimNames {
			if key == name {
				// exact, byte-for-byte match: this is the canonical registered
				// claim.
				continue
			}
			if strings.EqualFold(key, name) {
				return fmt.Errorf("ambiguous claim: key %q collides with registered claim %q under case folding", key, name)
			}
		}
	}
	return nil
}

// validateSigningAlgorithm checks whether the JWS "alg" (Algorithm) header
// parameter value for the given JWT matches any given in expectedAlgorithms.
// If expectedAlgorithms is empty, RS256 will be expected by default.
func validateSigningAlgorithm(token string, expectedAlgorithms []Alg) error {
	if err := SupportedSigningAlgorithm(expectedAlgorithms...); err != nil {
		return err
	}

	jws, err := jose.ParseSigned(token, joseSignatureAlgorithms())
	if err != nil {
		return err
	}

	if len(jws.Signatures) == 0 {
		return fmt.Errorf("token must be signed")
	}
	if len(jws.Signatures) == 1 && len(jws.Signatures[0].Signature) == 0 {
		return fmt.Errorf("token must be signed")
	}
	if len(jws.Signatures) > 1 {
		return fmt.Errorf("token with multiple signatures not supported")
	}

	if len(expectedAlgorithms) == 0 {
		expectedAlgorithms = []Alg{RS256}
	}

	actual := Alg(jws.Signatures[0].Header.Algorithm)
	for _, expected := range expectedAlgorithms {
		if expected == actual {
			return nil
		}
	}

	return fmt.Errorf("token signed with unexpected algorithm")
}

// validateAudience returns an error if audClaim does not contain any audiences
// given by expectedAudiences. If expectedAudiences is empty, it skips validation
// and returns nil.
func validateAudience(expectedAudiences, audClaim []string) error {
	if len(expectedAudiences) == 0 {
		return nil
	}

	for _, v := range expectedAudiences {
		if contains(audClaim, v) {
			return nil
		}
	}

	return errors.New("audience claim does not match any expected audience")
}

func contains(sl []string, st string) bool {
	for _, s := range sl {
		if s == st {
			return true
		}
	}
	return false
}
