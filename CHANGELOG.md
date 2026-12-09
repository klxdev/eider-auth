# Changelog

eider-auth's versions (semver). Before 1.0 the MAJOR.MINOR is the Eider toolchain's it goes
with (`eider` in eider.toml), the PATCH its own.

## 0.10.1

For Eider 0.10.3 and later 0.10 toolchains: `auth.password` uses the crypto package's `pbkdf2` and
`scrypt`, which 0.10.3 added (eider-lang #277). Additions only: every function of 0.10.0 has its
signature and its results, hashes stored by 0.10.0 verify unchanged, and `hash` still makes PBKDF2
hashes.

**Needs Eider 0.10.3.** eider.toml still says `eider = "0.10"`: the key takes a MAJOR.MINOR and no
patch version, so the compiler cannot refuse an older 0.10 toolchain with E0811. Eider 0.10.0 to
0.10.2 fail with ``unknown function `crypto.pbkdf2` `` (E0112) in password.ei, on source lines that
say which toolchain is needed; `scripts/env.sh` checks the version and says it in words. With such a
toolchain, upgrade it or stay on eider-auth 0.10.0.

- PBKDF2 is computed by the backend (`crypto.pbkdf2`) and no longer by a loop in Eider over its
  HMAC: 0.07 s instead of 0.6 s for the default 600,000 iterations (OpenSSL 3.5 backend), the same
  bytes. `pbkdf2_hmac_sha256` keeps its signature; above the hundred million iterations the backend
  call accepts it still runs the old loop.
- scrypt (RFC 7914), the memory-hard choice, in the PHC format `$scrypt$ln=17,r=8,p=1$<salt>$<hash>`:
  `ScryptParams`, `scrypt_params()` (N = 2^17, r = 8, p = 1: 128 MiB, the OWASP figure),
  `hash_scrypt`, `hash_scrypt_with_salt`, `needs_rehash_scrypt`, `verify_dummy_scrypt`,
  `scrypt_available()`. A new hash has `ln` 10 to 18, r and p 1 to 16, at most 256 MiB (r * N up to
  2^21) and r * N * p up to 2^22.
- `verify` checks both kinds. A stored scrypt hash is run only within the same limits (with `ln` from
  1): anything above is `Err(Unsupported)` before any work, as PBKDF2 above 10,000,000 iterations
  is. `needs_rehash` is true for a scrypt hash (as it was: another algorithm) and
  `needs_rehash_scrypt` for a PBKDF2 hash, so stored hashes move either way at the next login.
- On a backend without scrypt (LibreSSL; a FIPS module, which refuses it) `scrypt_available()` is
  false and `hash_scrypt` and `verify` of a scrypt hash are `Err(Unsupported)`; PBKDF2 works
  everywhere.
- `Error` has no new variant (a `match` over it still compiles), and `error_text` is unchanged:
  `Unsupported` ("the stored hash uses another algorithm") is also the answer for scrypt costs over
  the limits and for scrypt on a backend without it, as it already was for too many PBKDF2
  iterations.
- No Argon2id: the crypto package has none (only OpenSSL among its backends does).
- Tests: `tests/password_scrypt_test.ei`, with `tests/scrypt_ref.py`; the recorded outputs of the
  0.10.0 tests are unchanged except for two lines added at the end of `tests/readme_test.out` for the
  new README example.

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
