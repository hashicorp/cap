// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: MPL-2.0

package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/hashicorp/cap/oidc"
	"github.com/stretchr/testify/require"
)

// A fixed ML-DSA-44 public key, so that tests also run without crypto/mldsa
// (Go < 1.27).
const (
	mldsaFixturePEM = `-----BEGIN PUBLIC KEY-----
MIIFMjALBglghkgBZQMEAxEDggUhAJmqdVajeQIpcoxQZaeCqros5CWC5X83lBVX
RAYYX9GW4XXnLWWSxDzW27fvz9UhqW9QrUX+imlyY+z/rgBc+HXE1f0VXNO/pNm/
4juAH4bleJFnmKOJXfyU5T8IJCdSLa0U+xInW6RsztlKPgVWo85CN09bgpvHO5Xj
a54lFGEdEPr7n0t2EoElSO+4R+YF/nrWQ4mg3ITrHf3Tcb7G35YIYlf2B72rFQJu
crCjpzv//ADCldphUwEN70XKaKINbCQffN6wUJ7ZIfngjzvJyXTc6vtyxi+oGx44
EAKTmsKo4yDGFYkppcCDYhjkp+LhMHy8VFHuwDxMd+TbnW+sEAdOJLCLi9aO3TPN
ju1MX4wE5Qihx7Py5eP7FaJq9yTfbPJNAhssdAL09SI6kqZ4ZkFnQ1t075bkVoo0
pupPuzBuUgVqJczC0GRP1ZZsV4H9BGuQQCL/aPUh1dtWKX6POvt2P0jIojchtZKf
hEImNdUl4G+uUsF9xKucRyQIFfT+n5XQk8cd8M5bsIkPQH5iYp3eMfIMJcHGz9nl
/gRSrnnjVZsRptdyyzeVITC6xMF5sn2LHQ/fCto/F6DAtzb887Q/8bdoCx1G3VBo
kVbap9/rK3rbloAfDoAOwhPmQP7e+RHKtjAQIOwqRHHKg2rfii4T9Yaheb8BVGJW
vRBqt+dfNU4Ep2bLxnDhvoh8M2T2M68OERcB0bizOPpTQjthl0OPKVYYpDbyMAjF
yD9t4BMKMZbtHAh8zvrHStvDXdrq2sRc+VOypqcPt8KjRCq+qEtrSVF5LQwjQuhk
1DOUUFPuqi1MalBAbQjMOetLWZ3nhRlDLgkV4FrnjLkd6jaQ9S047gDjVnqjh9hA
YjWDyvqrJyQyj1Zqc/0O5qR9kd4lNsflF2Eqkpnspoq9izy0sOp2Grw4NZkf1ak4
SEHQy1fc52fD4Mk1acVLVTAxH6p4YOIA9EobP7KtRi4yUtYFUkT6UcNGNGeQRPkv
V9JIg4dxM/yCDGV/dMqovPIbwmCZC22tFZkpk5rgf5PSU6UCCw7Nh/7itrczh8nn
rw8mit5B/682ZHG2UD5qlmF2pQ0GSuVWEMzA+1589zS+oOugg+IJ73i5OX8QMGP+
0Bzab3YCbC5n11rAlmjtI9DDQcS2r7difbVXdDAZj9zpcMiaenRmzDPy97a4TbQJ
ttdRMUhHBfgjrAA4MDqnoorQX1Jbdrs9eYKTE7IOK2ScubMDIovhetQ8hrkhVdlZ
Qw/p1U1HqwwPHFJRwSq+SdEGRYWkRZvSpdsKav4/+DQ7HwThKN8k7YS5zX7+GLyl
YRT/Q6YLsVSlbKieBO5JxGpefZ3f+7ouP8GY3n7d3/Q+3oBWBmxz9Pwb1GfK7yzA
o/D7MZEsmSXa5O0RZsLxmT1TGiZPwWQvIE4fvL/iNDmtG2CckpiM+fHr40Le7lfA
FJ+Vldv7a9KTDR55yXRuWdv4MZP5xhey46C/UiZ0CorOtLNzj7W1+Ing2b7bCRr0
k/5XznbfyVsIWjKQz+waytKbjzgTnDz/uoIiU07aZXXzQwIWq2+fahllmu1BhYQN
GMheY4cKPvfOY/+A0KGcA2dwhyc76eCwzPBftRdjsxva2gN3Q+fgOYU6kWPb8Vgs
ERZUGdbzSSPtt3JkO3IDUx3pVKAMEa1q+gmQpe3uhx3sUu3RxnE3tH8qXY5i3iDT
gkN/O+kZtPJpFg5uh0zPQnqcI31UkTO/KthIDfiOjHdy7hUSE9g=
-----END PUBLIC KEY-----
`
	mldsaFixtureJWK = `{"kty":"AKP","kid":"ml-dsa-44-fixture","alg":"ML-DSA-44","pub":"map1VqN5AilyjFBlp4KquizkJYLlfzeUFVdEBhhf0ZbhdectZZLEPNbbt-_P1SGpb1CtRf6KaXJj7P-uAFz4dcTV_RVc07-k2b_iO4AfhuV4kWeYo4ld_JTlPwgkJ1ItrRT7EidbpGzO2Uo-BVajzkI3T1uCm8c7leNrniUUYR0Q-vufS3YSgSVI77hH5gX-etZDiaDchOsd_dNxvsbflghiV_YHvasVAm5ysKOnO__8AMKV2mFTAQ3vRcpoog1sJB983rBQntkh-eCPO8nJdNzq-3LGL6gbHjgQApOawqjjIMYViSmlwINiGOSn4uEwfLxUUe7APEx35Nudb6wQB04ksIuL1o7dM82O7UxfjATlCKHHs_Ll4_sVomr3JN9s8k0CGyx0AvT1IjqSpnhmQWdDW3TvluRWijSm6k-7MG5SBWolzMLQZE_VlmxXgf0Ea5BAIv9o9SHV21Ypfo86-3Y_SMiiNyG1kp-EQiY11SXgb65SwX3Eq5xHJAgV9P6fldCTxx3wzluwiQ9AfmJind4x8gwlwcbP2eX-BFKueeNVmxGm13LLN5UhMLrEwXmyfYsdD98K2j8XoMC3NvzztD_xt2gLHUbdUGiRVtqn3-sretuWgB8OgA7CE-ZA_t75Ecq2MBAg7CpEccqDat-KLhP1hqF5vwFUYla9EGq35181TgSnZsvGcOG-iHwzZPYzrw4RFwHRuLM4-lNCO2GXQ48pVhikNvIwCMXIP23gEwoxlu0cCHzO-sdK28Nd2uraxFz5U7Kmpw-3wqNEKr6oS2tJUXktDCNC6GTUM5RQU-6qLUxqUEBtCMw560tZneeFGUMuCRXgWueMuR3qNpD1LTjuAONWeqOH2EBiNYPK-qsnJDKPVmpz_Q7mpH2R3iU2x-UXYSqSmeymir2LPLSw6nYavDg1mR_VqThIQdDLV9znZ8PgyTVpxUtVMDEfqnhg4gD0Shs_sq1GLjJS1gVSRPpRw0Y0Z5BE-S9X0kiDh3Ez_IIMZX90yqi88hvCYJkLba0VmSmTmuB_k9JTpQILDs2H_uK2tzOHyeevDyaK3kH_rzZkcbZQPmqWYXalDQZK5VYQzMD7Xnz3NL6g66CD4gnveLk5fxAwY_7QHNpvdgJsLmfXWsCWaO0j0MNBxLavt2J9tVd0MBmP3OlwyJp6dGbMM_L3trhNtAm211ExSEcF-COsADgwOqeiitBfUlt2uz15gpMTsg4rZJy5swMii-F61DyGuSFV2VlDD-nVTUerDA8cUlHBKr5J0QZFhaRFm9Kl2wpq_j_4NDsfBOEo3yTthLnNfv4YvKVhFP9DpguxVKVsqJ4E7knEal59nd_7ui4_wZjeft3f9D7egFYGbHP0_BvUZ8rvLMCj8PsxkSyZJdrk7RFmwvGZPVMaJk_BZC8gTh-8v-I0Oa0bYJySmIz58evjQt7uV8AUn5WV2_tr0pMNHnnJdG5Z2_gxk_nGF7LjoL9SJnQKis60s3OPtbX4ieDZvtsJGvST_lfOdt_JWwhaMpDP7BrK0puPOBOcPP-6giJTTtpldfNDAharb59qGWWa7UGFhA0YyF5jhwo-985j_4DQoZwDZ3CHJzvp4LDM8F-1F2OzG9raA3dD5-A5hTqRY9vxWCwRFlQZ1vNJI-23cmQ7cgNTHelUoAwRrWr6CZCl7e6HHexS7dHGcTe0fypdjmLeINOCQ3876Rm08mkWDm6HTM9CepwjfVSRM78q2EgN-I6Md3LuFRIT2A"}`
)

// mldsaTestExpected pins Now to the iat of testJWTClaims so that the claims
// returned by Validate can be compared with testJWTClaims.
func mldsaTestExpected(algs ...Alg) Expected {
	return Expected{
		Issuer:            "https://example.com/",
		Subject:           "alice@example.com",
		ID:                "abc123",
		Audiences:         []string{"www.example.com"},
		SigningAlgorithms: algs,
		Now: func() time.Time {
			return time.Unix(1611699344, 0)
		},
	}
}

func mldsaTestJWKSServer(t *testing.T, keys ...json.RawMessage) *httptest.Server {
	t.Helper()
	jwks, err := json.Marshal(struct {
		Keys []json.RawMessage `json:"keys"`
	}{Keys: keys})
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// An IdP that adds an ML-DSA key to its JWKS must not break tokens signed with
// classic algorithms, also when built without ML-DSA support.
func TestMLDSA_JSONWebKeySet_ClassicAlgWithMLDSAKey(t *testing.T) {
	ctx := context.Background()
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecJWK, err := json.Marshal(jose.JSONWebKey{
		Key:       ecPriv.Public(),
		KeyID:     testKeyID,
		Algorithm: string(ES256),
		Use:       "sig",
	})
	require.NoError(t, err)
	srv := mldsaTestJWKSServer(t, json.RawMessage(mldsaFixtureJWK), ecJWK)

	keySet, err := NewJSONWebKeySet(ctx, srv.URL, "")
	require.NoError(t, err)
	v, err := NewValidator(keySet)
	require.NoError(t, err)

	token := oidc.TestSignJWT(t, ecPriv, string(ES256), testJWTClaims(t), []byte(testKeyID))
	got, err := v.Validate(ctx, token, mldsaTestExpected(ES256))
	require.NoError(t, err)
	require.Equal(t, testJWTClaims(t), got)
}
