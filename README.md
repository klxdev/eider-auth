# eider-auth

Authentication for [Eider](https://github.com/klxdev/eider-lang) programs (eider-lang issue 121):

| module | what it is |
|---|---|
| `auth.jwt` | JSON Web Tokens: compact JWS (RFC 7515), claims (RFC 7519), JWK and JWK Sets (RFC 7517), sign and verify |
| `auth.password` | password hashing: PBKDF2-HMAC-SHA256 or scrypt in the PHC string format, `verify`, `needs_rehash` |
| `auth.oauth` | an OAuth 2.0 client: authorization code grant with PKCE (RFC 6749, RFC 7636), refresh |
| `auth.oidc` | OpenID Connect: discovery, the provider's keys with a cache, ID token validation (Core 3.1.3.7) |
| `auth.httpfetch` | the HTTP calls of `oauth` and `oidc` through eider-http's client |
| `auth` | `Secret` (bytes that do not print), strict base64url, constant-time comparison, random tokens |

Every primitive (HMAC, RSA, ECDSA, Ed25519, SHA-2, random bytes, constant-time comparison) is the
toolchain's `crypto` package over its libcrypto backend, PBKDF2 and scrypt included since 0.10.1.
Nothing here implements one.

Status: version 0.10.1 (CHANGELOG.md). It needs Eider 0.10.3 or newer (see "Using it"). It has had no outside review or audit, and it has not been run
against a real identity provider: the OAuth and OpenID Connect tests use a provider that is a function
in the test. Read "Not guaranteed, not implemented" before relying on it.

eider-http already has `http.jwt`, which this package's `auth.jwt` was adapted from. `auth.jwt` is
stricter in a few places (below). Two JWT implementations are one too many; which one stays is a
decision for the maintainers of both, and is not made here.

## Using it

eider.toml:

```toml
[deps.auth]
git = "https://github.com/klxdev/eider-auth.git"
version = "0.10.1"
uses = ["clock", "fs", "io", "net", "threads"]     # "io" alone if you use only auth.jwt and auth.password

[deps.crypto]
toolchain = true
uses = ["io"]
```

eider-auth 0.10.1 needs Eider 0.10.3 or newer: `auth.password` calls `crypto.pbkdf2` and
`crypto.scrypt`, which the toolchain's crypto package has from 0.10.3 on. eider.toml cannot say so:
its `eider = "0.10"` names a MAJOR.MINOR series, and a toolchain accepts no patch version there
(`eider = ">=0.10.3"` is refused by every 0.10 toolchain, E0811). So Eider 0.10.0 to 0.10.2 do not
answer with E0811 but with ``error[E0112]: unknown function `crypto.pbkdf2` `` (and `crypto.scrypt`,
`crypto.scrypt_supported`) in password.ei; the source lines the error shows say "needs Eider 0.10.3
or newer". With an older toolchain, upgrade it (`eider toolchain install 0.10`) or stay on eider-auth
0.10.0. This package's own scripts check the toolchain's version and say it in words
(`scripts/env.sh`).

The examples below are the functions of `tests/readme_test.ei`, word for word; that test compiles and
runs them. `lit(s)` is `s.bytes()`.

### JWT

```eider
fn issue(key: auth.Secret, user: str, now: i64) -> Result[List[u8], String] uses io {
    let payload = jwt.claims().str("iss", lit("https://app.example")).str("aud", lit("api")).str("sub", lit(user)).int("iat", now).int("exp", now + 900).json()
    jwt.sign(jwt.HS256, jwt.SignHmac(key), List.new(), payload)
}

fn check(key: auth.Secret, token: List[u8]) -> Result[List[u8], jwt.Error] uses clock {
    let mut v = jwt.validation(List[jwt.HS256])       // the algorithms this service accepts
    v.issuer = Some(lit("https://app.example"))
    v.audience = Some(lit("api"))
    v.leeway = 30
    let c = jwt.verify(token, jwt.single(jwt.Hmac(key)), v)?
    match c.subject() {
        Some(sub) => Ok(sub)
        None => Err(jwt.MissingClaim("sub"))
    }
}
```

With another party's public keys (a JWK Set):

```eider
fn check_with_jwks(jwks: List[u8], token: List[u8]) -> Result[jwt.Claims, String] uses clock {
    let keys = jwt.parse_jwks(jwks, jwt.jwk_options())?     // public keys only; "oct" keys are skipped
    let mut v = jwt.validation(List[jwt.RS256, jwt.ES256])
    v.issuer = Some(lit("https://idp.example"))
    v.audience = Some(lit("api"))
    match jwt.verify(token, keys, v) {
        Ok(c) => Ok(c)
        Err(e) => Err(jwt.error_text(e))
    }
}
```

Algorithms: HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, EdDSA
(Ed25519). That is everything the crypto package can do. Not available: ES512 (the package has no
P-521), ES256K, Ed448.

What `verify` guarantees. A token is accepted only when all of these hold:

- Its algorithm is in the list the caller gave (`validation(algs)` has no default list, and an empty
  list accepts nothing). `none` is not an algorithm of this library in any spelling.
- The algorithm fits the type of the key: an HMAC secret takes HS\* only, an RSA key RS\* and PS\*, a
  P-256 key ES256, a P-384 key ES384, an Ed25519 key EdDSA. The type of a key is fixed where the key
  is made (`jwt.Hmac`, `jwt.Rsa`, ...), so a token cannot have an RSA public key used as an HMAC secret.
  A key set entry can also be bound to one algorithm (`add_for`, a JWK's `alg`).
- The key is chosen by `kid` from the caller's set. A `kid` the set does not hold fails (no other key
  is tried); a token without `kid` needs a set of exactly one key. Keys the token brings along (`jwk`,
  `jku`, `x5u`, `x5c`) are never read.
- The signature verifies. HMAC tags are compared in constant time. HMAC keys shorter than the hash
  output are refused (RFC 7518 section 3.2), RSA keys under 2048 bits too (by the crypto package).
- The three parts are strict base64url: no padding, no other characters, no non-zero unused bits, so a
  token has one spelling. The header and the payload are each one JSON object with no repeated member
  name (eider-json reports duplicates; they are refused at any depth).
- No `crit` and no `b64` header.
- `exp` is present and in the future (required unless `require_exp = false`), `nbf` is not in the
  future, `iat` is not in the future, each with `leeway` seconds (0 to 300).
- `iss` equals `issuer` when one is set. `aud` contains `audience`; a token with an `aud` is refused
  when no audience is expected, unless `ignore_audience` is set (RFC 7519 section 4.1.3).
- `typ` equals `Validation.typ` when one is set; `iat` is at most `max_age` seconds old when set.
- It is at most `max_size` bytes (default 8192), checked before anything is decoded.

The signature is checked before the payload is parsed. `jwt.verify_at(token, keys, v, now)` takes the
time as an argument. `jwt.verify_jws` verifies a JWS whose payload is not claims. `jwt.peek` reads the
`alg` and `kid` of a token without verifying anything (for choosing a key set; its result is not to
be trusted for anything else).

Where `auth.jwt` differs from `http.jwt`: keys are typed and secrets are `auth.Secret`; short HMAC keys
are refused; a token carrying `aud` is refused when no audience is expected; `kid` selection never
falls back to trying every key; `crit` and `b64` are refused; the leeway is capped at 300 s.

### Password hashing

```eider
fn register(pw: List[u8]) -> Result[List[u8], password.Error] uses io {
    password.hash(pw)        // "$pbkdf2-sha256$i=600000$<salt>$<hash>", a new salt each time
}

fn login(pw: List[u8], stored: Option[List[u8]]) -> bool {
    match stored {
        Some(s) => match password.verify(pw, s) {
            Ok(same) => same
            Err(_) => false                                  // a stored string that is not a hash: log it
        }
        None => password.verify_dummy(pw, password.params())     // unknown user: the same work, then false
    }
}

fn upgrade(pw: List[u8], stored: List[u8]) -> Option[List[u8]] uses io {
    // after a successful login: a hash made with weaker parameters is replaced
    if !password.needs_rehash(stored, password.params()) { return None }
    match password.hash(pw) {
        Ok(h) => Some(h)
        Err(_) => None
    }
}
```

`hash` makes a PBKDF2-HMAC-SHA256 hash (RFC 8018 section 5.2) with 600,000 iterations, a 16-byte
random salt and a 32-byte hash, as in 0.10.0; strings stored by 0.10.0 verify unchanged. 600,000 is
the figure of the OWASP Password Storage Cheat Sheet for PBKDF2-HMAC-SHA256 (read in December 2026).

Since 0.10.1 there is also scrypt (RFC 7914), the memory-hard choice:

```eider
fn register_scrypt(pw: List[u8]) -> Result[List[u8], password.Error] uses io {
    // "$scrypt$ln=17,r=8,p=1$<salt>$<hash>"; Err(Unsupported) on a backend without scrypt
    password.hash_scrypt(pw, password.scrypt_params())
}

fn login_scrypt(pw: List[u8], stored: Option[List[u8]]) -> bool {
    match stored {
        Some(s) => match password.verify(pw, s) {            // a PBKDF2 hash or a scrypt one
            Ok(same) => same
            Err(_) => false
        }
        None => password.verify_dummy_scrypt(pw, password.scrypt_params())
    }
}

fn upgrade_scrypt(pw: List[u8], stored: List[u8]) -> Option[List[u8]] uses io {
    // after a successful login: PBKDF2 hashes and weaker scrypt hashes move to the current parameters
    if !password.scrypt_available() { return None }
    if !password.needs_rehash_scrypt(stored, password.scrypt_params()) { return None }
    match password.hash_scrypt(pw, password.scrypt_params()) {
        Ok(h) => Some(h)
        Err(_) => None
    }
}
```

`scrypt_params()` is N = 2^17, r = 8, p = 1 (`ln=17`: 128 MiB a hash), the first of the scrypt
settings of the same OWASP sheet, with a 16-byte salt and a 32-byte hash. The sheet's others trade
memory for passes and are given as equal in defense: N = 2^16 with p = 2 (64 MiB), 2^15 with p = 3,
2^14 with p = 5, 2^13 with p = 10 (8 MiB), all with r = 8: `password.ScryptParams(16, 8, 2, 16, 32)`
and so on.

### Limitations: which one, and what neither is

- **scrypt where you can.** It is memory-hard: every guess needs the 128 MiB, which is what makes
  guessing on GPUs and ASICs expensive. The OWASP sheet puts it second, after Argon2id, and PBKDF2
  last, for when FIPS-140 compliance is required. The price is the server's: 128 MiB and about
  0.3 s of one core for each login being checked (measured with the OpenSSL 3.5 backend on the
  machine this was written on), so limit how many are checked at once and rate-limit logins, or they
  are a way to exhaust the server's memory. With less memory to spare, take one of the smaller
  settings above.
- **PBKDF2 for the rest.** It is not memory-hard: an attacker with GPUs or ASICs tests guesses far
  more cheaply than against scrypt, and it is the weakest of the choices OWASP lists. Use it when
  the backend has no scrypt (LibreSSL), when the backend runs as a FIPS module (scrypt is not a
  FIPS-approved algorithm and the backend refuses it; PBKDF2 is approved), or when the machine cannot
  give a login the memory. `password.scrypt_available()` says whether the linked backend has scrypt;
  without it `hash_scrypt` and `verify` of a scrypt hash are `Err(Unsupported)`, so do not store
  scrypt hashes in a database that a program on such a backend must also check.
- **PBKDF2 is now the backend's own** (`crypto.pbkdf2`, Eider 0.10.3): 0.07 s for the 600,000
  iterations on that machine. 0.10.0 ran the loop in Eider, an HMAC call per iteration, and took
  0.6 s, so the defender paid about nine times what an attacker's native implementation pays per
  guess. The bytes are the same.
- **No Argon2id**, which OWASP lists first. Of the libraries behind the toolchain's crypto package
  only OpenSSL (3.2 and later) has it; AWS-LC, the default backend, BoringSSL and LibreSSL do not,
  the crypto package offers what its backends compute, and this library implements no primitive
  itself. No bcrypt either.
- **`hash` did not change its algorithm.** It makes PBKDF2 hashes as before; scrypt is chosen by
  calling `hash_scrypt`. `verify` checks both kinds, so a database moves over one login at a time:
  `needs_rehash_scrypt` is true for a PBKDF2 hash (and for a scrypt hash with less memory or less
  work than asked for), `needs_rehash` is true for a scrypt hash. During the move a login takes the
  time of that user's own hash, 0.07 s or 0.3 s, so the response time tells which kind a user has
  (not whether the password was close); `verify_dummy` and `verify_dummy_scrypt` each match one
  kind, and the one to call for an unknown user is that of the new hashes.
- **A stored hash decides how much work `verify` does**, so what it may ask for is bounded, and a
  string beyond the bounds is `Err(Unsupported)` before anything is computed: PBKDF2 up to
  10,000,000 iterations (a new hash: 1,000 or more); scrypt up to `ln=18`, r and p up to 16, r * N up to 2^21 (256 MiB) and
  r * N * p up to 2^22. The costliest hash of either kind takes a little over a second on that
  machine. `hash_scrypt` refuses the same parameters, and `ln` below 10.

The format is the PHC string format: `$pbkdf2-sha256$i=<iterations>$<salt>$<hash>` and
`$scrypt$ln=<log2 N>,r=<r>,p=<p>$<salt>$<hash>`, salt and hash in standard base64 without padding.
Parsing is strict (exactly these fields in this order, no leading zeros, no padding, no unused bits;
the bounds above; salt 16 to 64 bytes for a new hash and 8 to 64 for a stored one, hash 16 to 64
bytes). Other formats (`$argon2id$`, `$2b$`, passlib's `$pbkdf2-sha256$29000$...`, crypt(3)'s `$7$`
scrypt) are `Err(Unsupported)` or `Err(Malformed)`: of the hashes of another system only those in
these two forms can be verified.

`verify` compares the derived bytes with the stored ones in constant time. Its running time depends
on the algorithm, the costs and the lengths in the stored string, not on the password. A string that
does not parse or is beyond the bounds returns at once. Passwords are 1 to 4096 bytes and are hashed
as given (no Unicode normalization, NUL bytes included).

### OAuth 2.0 and OpenID Connect

```eider
// Once, at start: read the provider's metadata. `p` holds the cache of its keys.
fn connect(fetch: oauth.Fetch) -> Result[oidc.Provider, oidc.Error] {
    let meta = oidc.discover(fetch, lit("https://idp.example"), oidc.options())?
    Ok(oidc.provider(meta, oidc.options()))
}

fn my_client(p: oidc.Provider, secret: auth.Secret) -> oauth.Client {
    p.client("my-client-id", "https://app.example/callback").with_secret(secret, oauth.Basic).with_scopes(List["openid", "email"])
}

// Step 1: send the browser to `url`; keep `pending` in the user's server-side session.
fn begin(c: oauth.Client) -> Result[oauth.AuthRequest, oauth.Error] uses io {
    oauth.authorization_request(c, List.new())
}

// Step 2: the provider redirected back to /callback?<query>. `pending` is the one of step 1,
// taken out of the session (and removed from it: one use).
fn finish(p: oidc.Provider, fetch: oauth.Fetch, c: oauth.Client, pending: oauth.Pending, query: List[u8]) -> Result[oidc.Session, oidc.Error] uses clock {
    let mut prov = p.copy()       // in a server, keep one Provider behind a lock so the key cache is shared
    let s = prov.complete(fetch, c, pending, query, oidc.id_token_check(), time.unix_seconds())?
    // s.id is the validated ID token: s.id.subject() with s.id.issuer() identifies the user.
    // s.tokens.access_token and s.tokens.refresh_token are auth.Secret values.
    Ok(s)
}
```

The `fetch` for real use:

```eider
fn real_fetch() -> Result[oauth.Fetch, String] uses fs, net, io, clock, threads {
    let web = pool.system()?            // verifies servers against the operating system's CA bundle
    Ok(httpfetch.fetcher(web))
}
```

`oauth.Fetch` is `fn(Request) -> Result[Response, String]`: one function is all of HTTP that `oauth`
and `oidc` see, which is how the tests run a whole provider in the test process. Without OpenID
Connect, `oauth.client(id, redirect_uri, authorization_endpoint, token_endpoint)`,
`oauth.parse_callback` and `oauth.exchange` do the same flow for a plain OAuth 2.0 server;
`oauth.refresh(c, fetch, refresh_token, scopes)` uses a refresh token.

What the client does:

- Authorization code grant only, always with PKCE and only with `S256` (RFC 7636; RFC 9700 section
  2.1.1). There is no call for the implicit grant or the password grant, and `response_type`,
  `code_challenge_method` and the other parameters this client sets cannot be overridden through the
  extra parameters.
- A new `state`, PKCE verifier and (with the `openid` scope) `nonce` per request, 32 random bytes
  each from the crypto backend. If the generator fails the request fails.
- The callback: the `state` is compared with the pending one in constant time before the rest is
  read; a repeated parameter, a missing or empty code, a code together with an error, and an `iss`
  other than the provider's (RFC 9207) are refused. A provider whose metadata announces the `iss`
  parameter makes it required.
- Endpoints, the issuer and `jwks_uri` must be `https` URLs. `http` is accepted for `localhost`,
  `127.0.0.1` and `[::1]` only, and only with `allow_http_loopback` (development).
- The token request sends the client secret by HTTP Basic (`oauth.Basic`), in the form
  (`oauth.Post`), or not at all (`oauth.Public`). `auth.httpfetch` never follows a redirect.
- The token response must be status 200, `application/json`, one JSON object without repeated
  names, with an `access_token` and a `token_type` of `Bearer` (any case).
- Discovery: the document's `issuer` must be exactly the issuer asked for.
- The provider's JWK Set is cached for an hour (`Options.jwks_ttl`). A token with an unknown `kid`
  causes a new fetch (key rotation), at most one per minute (`jwks_min_refetch`). A set past its
  hour that cannot be fetched again is not used: validation fails. `oct` keys in the set are ignored.
- ID tokens, per OpenID Connect Core 3.1.3.7: signature by one of the provider's keys with an
  algorithm from `IdTokenCheck.algs` (default RS256 only); `iss` is the issuer; `aud` contains the
  client id and nothing the caller did not list in `trusted_audiences`; with several audiences `azp`
  must be present, and an `azp` must be the client id; `exp`; `iat` present and not in the future;
  `sub` present; `nonce` equal to the one sent (constant time); `acr` and `auth_time` when asked for;
  `at_hash` checked when the token has one. HS256/384/512 ID tokens are accepted only if the caller
  lists them, are checked with the client secret, and are refused for a client without one.

## Secrets

Keys, client secrets, codes, tokens, PKCE verifiers, `state` and `nonce` are `auth.Secret`. Printing
one, or any record that holds one (`Client`, `Pending`, `Tokens`, `Request`, `SigningKey`), shows
`<secret>`. `expose()` is the only way to the bytes: `grep -n 'expose()'` lists every such place.
Error values and their texts hold no secret and no request or response body: they hold fixed
descriptions, the HTTP status, the provider's `error` and `error_description` (printable ASCII, cut
to 64 and 200 bytes), and what the `Fetch` function reports for a failed call. The tests print these
records and errors (`tests/oidc_test.ei`, `tests/jwt_test.ei`).

What that does not cover: the bytes are ordinary lists in memory. They are not zeroed after use and
copies are not tracked. The authorization URL holds the `state`, the `nonce` and the PKCE challenge
(as the protocol requires); the verifier is not in it.

## Not guaranteed, not implemented

General:

- No audit, no outside review. No run against a real provider (Google, Microsoft, Keycloak, ...).
  No fuzzing, no sanitizer runs, no arm64 run (the machine this was written on has none of them).
- Constant time is claimed only for the comparisons named above (`CRYPTO_memcmp` in the backend).
  Parsing branches on the token's public parts.
- Storage is the caller's: where `Pending` lives between the two steps (it must be server-side, tied
  to the browser's session, and used once), where refresh tokens are kept, how sessions are made.
  There is no session, cookie or CSRF code here (eider-http has `cookie` and `csrf`).

JWT:

- No JWE (encrypted tokens), no nested tokens, no JSON serializations of JWS, no detached payloads.
- No replay protection: `jti` is readable but nothing remembers it. No revocation.
- Claims are read from the top level (`str`, `int`, `bool`, `time`, `audiences`; `Claims.doc` is the
  eider-json document for anything else). A NumericDate with a fraction is truncated; one with an
  exponent or a sign is refused.
- An EC public key from a JWK is checked for its form when it is imported; that the point is on
  the curve is checked by the crypto backend when the key is used to verify, not before.
- `parse_jwks` skips keys it cannot use (an unknown `kty`, curve or `alg`, a `use` other than `sig`,
  `oct` unless `allow_oct`) without reporting them. A key with private parameters is an error.

Password hashing: see "Limitations" above (no Argon2id; scrypt only where the backend has it; PBKDF2
is not memory-hard). No pepper, no strength rules, no breach check, no other formats. The scrypt
code was run with the OpenSSL 3.5 backend only, and with its FIPS provider for the case without
scrypt; not with AWS-LC, BoringSSL or LibreSSL.

OAuth 2.0 and OpenID Connect:

- Grants: authorization code and refresh only. No client credentials, device, token exchange, CIBA.
- No `private_key_jwt`, `client_secret_jwt` or mutual-TLS client authentication, no pushed
  authorization requests, request objects, DPoP, token introspection or revocation, dynamic
  registration, UserInfo call, logout of any kind, encrypted ID tokens, hybrid flow (`c_hash`).
- `at_hash` is checked when present and not required (Core 3.1.3.8 makes it optional in this flow).
- After a key rotation a token signed with the new key can be refused for up to a minute
  (`jwks_min_refetch`), when the set was fetched less than a minute before.
- The key cache lives in the `Provider` value. Copies do not share it: a server keeps one behind a
  lock. Nothing refreshes it in the background.
- The discovery document is read once by `discover`; it is not re-read.
- `expires_in` given as a string of digits is accepted (some providers send that).
- `auth.httpfetch` is tested over plain HTTP on the loopback. That https verifies the server is
  eider-http's and eider-tls's property (`pool.system()`); a `Fetch` you write yourself must verify
  certificates and must not follow redirects.
- Redirect URI matching is the provider's job. This client sends the same `redirect_uri` in both
  steps and nothing more.

## Tests

`sh scripts/test.sh` runs every `tests/*.ei` and compares its output with the recorded `.out`.

- `tests/jwt_test.ei` (239 lines of results): the examples of RFC 7515 Appendix A (HS256, RS256,
  ES256, and the unsecured A.5, which must fail), RFC 7520 section 4 (RS256, PS384, HS256; ES512 must
  be refused as unsupported), RFC 8037 Appendix A.4 (EdDSA), tokens signed by the `openssl` command
  for every algorithm, signing round trips, and attacks: `alg: none` and near-names of algorithms in 19 cases,
  algorithm confusion (HMAC with the public key in several encodings, RSA key with ES256, ...),
  truncated, empty, extended and bit-flipped signatures, DER instead of raw ECDSA signatures,
  padding and non-canonical base64url, every claim rule at its boundary, duplicate names, size
  limits, JWK Sets with unusable and hostile entries, and what printing a key shows.
- `tests/password_test.ei` (70 lines): PBKDF2-HMAC-SHA256 against RFC 7914 section 11 (the two
  vectors that are plain PBKDF2) and against Python's `hashlib` (including a 600,000-iteration PHC
  string), salts, limits, strict parsing, `needs_rehash`.
- `tests/password_scrypt_test.ei` (164 lines): scrypt against RFC 7914 section 12 (the third vector
  through `verify`; the second has a 4-byte salt and must be refused; the fourth needs 1 GiB and must
  be refused), against Python's `hashlib.scrypt` and against `tests/scrypt_ref.py`, a scrypt written
  out in Python that shares no code with a crypto library; 51 malformed strings; 21 stored hashes
  whose costs are over the limits, which must all be refused within a quarter of a second together
  (computing the first alone takes eight seconds); the parameters a new hash may have; a hash moved
  from PBKDF2 to scrypt and back; `needs_rehash_scrypt`; PBKDF2 at the edges (empty password, empty
  salt, 1024 bytes). On a backend without scrypt the test expects `Unsupported` wherever scrypt
  would be computed and prints the same lines.
- `tests/oidc_test.ei` (166 lines): discovery, the authorization request, 21 callbacks, the token
  endpoint with each client authentication and 10 broken responses, PKCE with another session's
  verifier, refresh with rotation, 40 logins against a provider that misbehaves in one way each
  (every step of Core 3.1.3.7), and the key cache through expiry, rotation and an outage.
- `tests/httpfetch_test.ei`: the fetcher against eider-http's server on the loopback.
- `tests/readme_test.ei`: the examples above.

`tests/vectors.ei` is generated by `tests/gen_vectors.py` (the RFC values, keys and tokens made with
the `openssl` command, PBKDF2 values from `hashlib`); the generated file is committed and the tests
need neither Python nor openssl. The scrypt strings are in `tests/password_scrypt_test.ei` itself, each
with the command that made it.

## Developing

```sh
sh scripts/build.sh                 # fetch the dependencies, check every module
sh scripts/test.sh                  # and run the tests
```

The toolchain (Eider 0.10.3 or newer) is the installed one or an eider-lang checkout (`EIDER_TOOLCHAIN=~/eider-lang`); the
dependencies (eider-json, eider-http and what that needs) come from sibling checkouts when they are
there (`scripts/env.sh`). The programs link the toolchain's crypto backend: AWS-LC by default, or
`EIDER_CRYPTO=openssl` (with `EIDER_OPENSSL_INCLUDE` when the headers are not installed) for the
system's OpenSSL 3. The recorded outputs were made with the OpenSSL 3.5 backend; they have not been
run with AWS-LC.

## Layout

```
auth.ei        Secret, b64url, ct_eq, random_token
jwt.ei         JWS, JWT, JWK
password.ei    PBKDF2-HMAC-SHA256 and scrypt, the PHC format
oauth.ei       the authorization code client, PKCE, the token endpoint
oidc.ei        discovery, the JWK Set cache, ID token validation
httpfetch.ei   oauth.Fetch over eider-http's client
tests/         *_test.ei with their .out, vectors.ei, gen_vectors.py, scrypt_ref.py
```
