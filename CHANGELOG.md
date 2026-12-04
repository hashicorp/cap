# cap CHANGELOG

Canonical reference for changes, improvements, and bugfixes for cap.

## Next

* fix (jwt): distinguish explicit Unix-epoch time claims (value `0`) from missing claims during validation
* saml: fix InResponseTo request-correlation bypass ([PR #192](https://github.com/hashicorp/cap/pull/192))
* feat (jwt, oidc): support ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9964) JWS signatures when built with Go 1.27 or later
* deps: bump github.com/go-jose/go-jose/v4 to v4.1.9 and github.com/coreos/go-oidc/v3 to v3.22.0
  * go-oidc checks the ID token signature before the claims: a token with a bad signature and an invalid claim (for example, expired) now returns `ErrInvalidSignature`, not the claim error
  * go-oidc ignores JWKS keys with an unsupported `alg`, `kty` or curve. Before, a key that go-jose could not parse (for example, an ML-DSA key) made the whole key set fail with `ErrInvalidJWKs`
  * `oidc.NewProvider` wraps the go-oidc `*IssuerMismatchError`, which has new error text, when the discovered issuer does not match
  * `golang.org/x/oauth2` is bumped to v0.36.0
  * go-jose v4.1.9 no longer exports `jose.ErrUnsupportedEllipticCurve`, and returns `jose.ErrUnsupportedKeyType` for unsupported curves

## 0.13.0

* feat (jwt): add optional callback to dynamically fetch key sets in validator ([PR #187](https://github.com/hashicorp/cap/pull/187))
* fix (saml): always validate response and assertion signatures when signatures are present ([PR #180](https://github.com/hashicorp/cap/pull/180))

## 0.12.0
* feat (oidc): add Claims for exposing provider server metadata ([PR #172](https://github.com/hashicorp/cap/pull/172))

## 0.11.0

* fix (ldap): fix slice append to be concurrent safe when searching for ldap
  groups ( [PR #167](https://github.com/hashicorp/cap/pull/167))

## 0.10.0
* fix: use constant time comparison when comparing token hashes ([PR #165](https://github.com/hashicorp/cap/pull/165))
* Bump golang.org/x/oauth2 from 0.21.0 to 0.27.0 ([PR #164](https://github.com/hashicorp/cap/pull/164))
* [Compliance] - PR Template Changes Required ([PR #163](https://github.com/hashicorp/cap/pull/163))
* dep: Pin action/cache to a contianer shad ([PR #161](https://github.com/hashicorp/cap/pull/161))
* Bump golang.org/x/net from 0.37.0 to 0.38.0 ([PR #160](https://github.com/hashicorp/cap/pull/160))
* Vault 33101 - Optionally ignore trailing slash in bound audience ([PR #159](https://github.com/hashicorp/cap/pull/159))
* Bump dependencies and update CI ([PR #158](https://github.com/hashicorp/cap/pull/158))



## 0.9.0

* feat (oidc): add WithClientAssertionJWT to enable "private key JWT" ([PR #155](https://github.com/hashicorp/cap/pull/155))

## 0.8.0

* feat (oidc): add WithVerifier ([PR #141](https://github.com/hashicorp/cap/pull/141))
* feat (ldap): add an option to enable sAMAccountname logins when upndomain is set ([PR #146](https://github.com/hashicorp/cap/pull/146))
* feat (saml): enhancing signature validation in SAML Response ([PR #144](https://github.com/hashicorp/cap/pull/144))
* chore: update dependencies in pkgs: cap, cap/ldap, cap/saml ([PR
  #147](https://github.com/hashicorp/cap/pull/147), [PR
  #148](https://github.com/hashicorp/cap/pull/148), [PR
  #149](https://github.com/hashicorp/cap/pull/149))
* chore: update CODEOWNERS ([PR
  #142](https://github.com/hashicorp/cap/pull/142),[PR
  #143](https://github.com/hashicorp/cap/pull/143) )

## 0.7.0

* Add ability to the SAML test provider to create signed SAML responses by
  @hcjulz ([PR: 135](https://github.com/hashicorp/cap/pull/135))
* Bump golang.org/x/net from 0.22.0 to 0.23.0 by @dependabot ([PR #136](https://github.com/hashicorp/cap/pull/136))
* feat (config): add support for a http.RoundTripper by @jimlambrt ([PR #137](https://github.com/hashicorp/cap/pull/137))
* chore: update deps by @jimlambrt ([PR #138](https://github.com/hashicorp/cap/pull/138))

## 0.6.0

* Add case insensitive user attribute keys configs for LDAP by @jasonodonnell in https://github.com/hashicorp/cap/pull/132
* chore (oidc, jwt, ldap): update deps by @jimlambrt in **https**://github.com/hashicorp/cap/pull/133
* Add empty anonymous group search configs by @jasonodonnell in https://github.com/hashicorp/cap/pull/134

## 0.5.0

### Improvements

* JWT
  * Adds ability to specify more than one `KeySet` used for token validation (https://github.com/hashicorp/cap/pull/128)

## 0.4.1

### Bug fixes

* SAML
  * Truncate issue instant to microseconds to support Microsoft Entra ID enterprise applications (https://github.com/hashicorp/cap/pull/126)

## 0.4.0

### Features

* SAML
  * Adds support for SAML authentication (https://github.com/hashicorp/cap/pull/99).

### Improvements

* LDAP
  * Add worker pool for LDAP token group lookups ([**PR**](https://github.com/hashicorp/cap/pull/98))

## 0.3.4

### Bug fixes

* OIDC/examples/cli
  * Use free port if OIDC_PORT is not set for the example ([**PR**](https://github.com/hashicorp/cap/pull/79))


## 0.3.3
### Bug fixes:
* LDAP
  * A more compete fix for `escapeValue(...)` and we've stopped exporting it ([**PR**](https://github.com/hashicorp/cap/pull/78))
## 0.3.2

### Bug fixes:
* Address a set of LDAP issues ([**PR**](https://github.com/hashicorp/cap/pull/77)):
  * Properly escape user filters when using UPN domains
  * Increase max tls to 1.3
  * Improve `EscapeValue(...)`
  * Use text template for rendering filters

## 0.3.1

### Bug Fixes
* Fixes integer overflow in `auth_time` claim validation when compiled for 32-bit
  architecture ([**PR**](https://github.com/hashicorp/cap/pull/76))

## 0.3.0
#### OIDC
* Add `ProviderConfig` which creates a provider that doesn't support
  OIDC discovery. It's probably better to use NewProvider(...) with discovery
  whenever possible ([**PR**](https://github.com/hashicorp/cap/pull/57) and [issue](https://github.com/hashicorp/cap/issues/55)).
* Improve WSL detection ([**PR**](https://github.com/hashicorp/cap/pull/51))
* Add option to allow all of IAT, NBF, and EXP to be missing
  ([**PR**](https://github.com/hashicorp/cap/pull/50))
* Validate sub and aud are present in an id_token ([**PR**](https://github.com/hashicorp/cap/pull/48))

#### LDAP
* Add better (more consistent) timeouts ([**PR**](https://github.com/hashicorp/cap/pull/61))
* Add better error msgs on failed search queries ([**PR**](https://github.com/hashicorp/cap/pull/60))
* Add new config fields for including/excluding user attrs ([**PR**](https://github.com/hashicorp/cap/pull/59))
* Add `WithUserAttributes(...)` option to the ldap package that allows callers
  to request that attributes be returned for the authenticating user ([**PR**](https://github.com/hashicorp/cap/pull/58))



## 0.2.0 (2022/04/08)
* Add support for LDAP/AD authentication ([**PR**](https://github.com/hashicorp/cap/pull/47))


## 0.1.1 (2021/06/24)

### Bug Fixes

* oidc: remove extra unused parameter to Info logging in TestProvider.startCachedCodesCleanupTicking
  ([PR](https://github.com/hashicorp/cap/pull/42)).

## 0.1.0 (2021/05/21)

v0.1.0 is the first release.  As a result there are no changes, improvements, or bugfixes from past versions.
