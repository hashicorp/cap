// Copyright IBM Corp. 2026
// SPDX-License-Identifier: MPL-2.0

package clientassertion

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/hashicorp/go-uuid"
)

// MLDSAAlgorithm is an ML-DSA signature algorithm defined by RFC 9964.
type MLDSAAlgorithm string

const (
	MLDSA44 MLDSAAlgorithm = "ML-DSA-44" // ML-DSA-44 (FIPS 204, RFC 9964)
	MLDSA65 MLDSAAlgorithm = "ML-DSA-65" // ML-DSA-65 (FIPS 204, RFC 9964)
	MLDSA87 MLDSAAlgorithm = "ML-DSA-87" // ML-DSA-87 (FIPS 204, RFC 9964)
)

// ErrInvalidKeyParameterSet indicates that a key's parameter set does not match
// the requested ML-DSA signature algorithm.
var ErrInvalidKeyParameterSet = errors.New("private key parameter set does not match algorithm")

// Validate checks that the algorithm is supported and matches the key's
// ML-DSA parameter set.
func (a MLDSAAlgorithm) Validate(key *mldsa.PrivateKey) error {
	const op = "MLDSAAlgorithm.Validate"
	if key == nil {
		return fmt.Errorf("%s: %w", op, ErrNilPrivateKey)
	}
	var params mldsa.Parameters
	switch a {
	case MLDSA44:
		params = mldsa.MLDSA44()
	case MLDSA65:
		params = mldsa.MLDSA65()
	case MLDSA87:
		params = mldsa.MLDSA87()
	default:
		return fmt.Errorf("%s: %w %q for ML-DSA key", op, ErrUnsupportedAlgorithm, a)
	}
	if key.PublicKey().Parameters() != params {
		return fmt.Errorf("%s: %w: algorithm %s, key %s", op, ErrInvalidKeyParameterSet, a, key.PublicKey().Parameters())
	}
	return nil
}

// NewJWTWithMLDSAKey creates a client assertion signed with an ML-DSA private key.
// alg must be MLDSA44, MLDSA65, or MLDSA87 and must match the key's parameter set.
// Supported options are WithKeyID and WithHeaders.
func NewJWTWithMLDSAKey(clientID string, audience []string,
	alg MLDSAAlgorithm, key *mldsa.PrivateKey, opts ...Option,
) (*JWT, error) {
	const op = "clientassertion.NewJWTWithMLDSAKey"
	j := &JWT{
		clientID: clientID,
		audience: audience,
		alg:      jose.SignatureAlgorithm(alg),
		key:      key,
		headers:  make(map[string]string),
		genID:    uuid.GenerateUUID,
		now:      time.Now,
	}
	var errs []error
	if clientID == "" {
		errs = append(errs, ErrMissingClientID)
	}
	if len(audience) == 0 {
		errs = append(errs, ErrMissingAudience)
	}
	if alg == "" {
		errs = append(errs, ErrMissingAlgorithm)
	}
	if key == nil {
		errs = append(errs, ErrMissingKey)
	} else if err := alg.Validate(key); err != nil {
		errs = append(errs, err)
	}
	for _, opt := range opts {
		if err := opt(j); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s: %w", op, errors.Join(errs...))
	}
	return j, nil
}
