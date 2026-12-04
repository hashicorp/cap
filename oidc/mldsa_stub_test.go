// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: MPL-2.0

//go:build !go1.27

package oidc

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMLDSA_Config_Validate_Unsupported(t *testing.T) {
	t.Parallel()
	for _, alg := range []Alg{MLDSA44, MLDSA65, MLDSA87} {
		t.Run(string(alg), func(t *testing.T) {
			assert, require := assert.New(t), require.New(t)
			c := &Config{
				Issuer:               "https://example.com/",
				ClientID:             "client-id",
				ClientSecret:         "client-secret",
				SupportedSigningAlgs: []Alg{alg},
			}
			err := c.Validate()
			require.ErrorContains(err, "unsupported algorithm "+string(alg))
			assert.Truef(errors.Is(err, ErrInvalidParameter), "Config.Validate() = %v, want %v", err, ErrInvalidParameter)
		})
	}
}
