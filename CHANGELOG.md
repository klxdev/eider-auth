# Changelog

eider-auth's versions (semver). Before 1.0 the MAJOR.MINOR is the Eider toolchain's it goes
with (`eider` in eider.toml), the PATCH its own.

## 0.10.0

The first version, for Eider 0.10 (eider-lang issue 121).

- `auth`: `Secret` (bytes that print as `<secret>` and compare in constant time), strict base64url,
  `ct_eq`, `random_token`.
- `auth.jwt`: compact JWS and JWT, sign and verify, with HS256/384/512, RS256/384/512, PS256/384/512,
  ES256, ES384 and EdDSA (Ed25519); JWK and JWK Sets. Verification takes the accepted algorithms and a
  key set; the algorithm must fit the key's type; `none` does not exist; `exp`, `nbf`, `iat` with
  leeway, `iss`, `aud`, `typ`, a size limit; strict base64url; repeated member names refused.
  Adapted from eider-http's `http.jwt`, with stricter rules (README).
- `auth.password`: PBKDF2-HMAC-SHA256, 600,000 iterations, in the PHC string format; `hash`, `verify`,
  `verify_dummy`, `needs_rehash`. PBKDF2 because the crypto package has no Argon2id or scrypt.
- `auth.oauth`: the authorization code grant with PKCE (`S256`), `state`, the `iss` response
  parameter, the token endpoint (code and refresh grants) with Basic, form or no client authentication.
- `auth.oidc`: discovery, the provider's JWK Set with a cache, ID token validation as OpenID Connect
  Core 3.1.3.7 lists it, `nonce`, `at_hash`.
- `auth.httpfetch`: the HTTP calls through eider-http's client, without redirects.

Not in this version: see "Not guaranteed, not implemented" in the README.
