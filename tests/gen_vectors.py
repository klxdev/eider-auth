#!/usr/bin/env python3
"""Writes tests/vectors.ei: the examples of RFC 7515, RFC 7520 and RFC 8037 taken from the
RFCs' text, and tokens signed by the openssl command with keys it generates.

    python3 tests/gen_vectors.py <dir with rfc7515.txt rfc7520.txt rfc8037.txt> > tests/vectors.ei

The RFC part is the same on every run. The openssl part is new keys and tokens on every run
(vectors.ei is committed, so the tests do not depend on openssl being installed).
"""
import base64, hashlib, json, os, re, subprocess, sys, tempfile

src = sys.argv[1]

def load(n):
    t = open(os.path.join(src, f"rfc{n}.txt")).read()
    return re.sub(r"\n+[^\n]*\[Page \d+\]\n\x0c\n[^\n]*\n+", "\n", t)

def tokens(t):
    out, cur = [], ""
    for line in t.split("\n"):
        s = line.strip()
        if s and re.fullmatch(r"[A-Za-z0-9_\-\.]+", s) and line.startswith("  "):
            cur += s
        else:
            if cur.count(".") == 2 and len(cur) >= 120 and cur not in out:
                out.append(cur)
            cur = ""
    return out

def jwks(t):
    out, i = [], 0
    while True:
        i = t.find("{", i)
        if i < 0:
            return out
        d, j = 0, i
        while j < len(t):
            if t[j] == "{":
                d += 1
            elif t[j] == "}":
                d -= 1
                if d == 0:
                    break
            j += 1
        blk = t[i : j + 1]
        if '"kty"' in blk and len(blk) < 6000:
            try:
                out.append(json.loads("".join(l.strip() for l in blk.split("\n"))))
                i = j + 1
                continue
            except ValueError:
                pass
        i += 1

def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def public(o):
    return {k: v for k, v in o.items() if k not in ("d", "p", "q", "dp", "dq", "qi")}

items = []
def put(name, value):
    items.append((name, value))

# ---- RFC 7515 Appendix A
t = load(7515)
tk = tokens(t)
ks = [o for o in jwks(t) if "keys" not in o]
put("RFC7515_A1_TOKEN", tk[0])
put("RFC7515_A1_KEY", ks[0]["k"])
put("RFC7515_A2_TOKEN", tk[1])
put("RFC7515_A2_JWK", json.dumps(public(ks[1])))
put("RFC7515_A2_PRIVATE_JWK", json.dumps(ks[1]))
put("RFC7515_A3_TOKEN", tk[2])
put("RFC7515_A3_JWK", json.dumps(public(ks[2])))
put("RFC7515_A3_D", ks[2]["d"])
put("RFC7515_A4_TOKEN", tk[3])
put("RFC7515_A4_JWK", json.dumps(public(ks[3])))
# A.5: the Unsecured JWS, which the RFC gives as its three parts
put("RFC7515_A5_TOKEN", "eyJhbGciOiJub25lIn0." + tk[0].split(".")[1] + ".")
put("RFC7515_E_TOKEN", tk[4])

# ---- RFC 7520 sections 3 and 4
t = load(7520)
tk = tokens(t)
ks = [o for o in jwks(t) if "keys" not in o]
rsa = [o for o in ks if o.get("kid") == "bilbo.baggins@hobbiton.example" and o["kty"] == "RSA" and "d" not in o][0]
ec = [o for o in ks if o.get("kid") == "bilbo.baggins@hobbiton.example" and o["kty"] == "EC" and "d" not in o][0]
oct_ = [o for o in ks if o.get("kid") == "018c0ae5-4d9b-471b-bfd6-eef314bc7037"][0]
put("RFC7520_RSA_JWK", json.dumps(rsa))
put("RFC7520_EC_JWK", json.dumps(ec))
put("RFC7520_OCT_JWK", json.dumps(oct_))
put("RFC7520_4_1_TOKEN", [x for x in tk if x.startswith(b64u(b'{"alg":"RS256"'))][0])
put("RFC7520_4_2_TOKEN", [x for x in tk if x.startswith(b64u(b'{"alg":"PS384"'))][0])
put("RFC7520_4_3_TOKEN", [x for x in tk if x.startswith(b64u(b'{"alg":"ES512"'))][0])
hs = [x for x in tk if x.startswith(b64u(b'{"alg":"HS256"')[:-1])]
put("RFC7520_4_4_TOKEN", [x for x in hs if ".." not in x][0])
put("RFC7520_4_5_DETACHED", [x for x in hs if ".." in x][0])

# ---- RFC 8037 Appendix A
t = load(8037)
tk = tokens(t)
ks = [o for o in jwks(t) if o.get("crv") == "Ed25519"]
put("RFC8037_A4_TOKEN", tk[0])
put("RFC8037_A_SEED", ks[0]["d"])
put("RFC8037_A_JWK", json.dumps(public(ks[0])))

# ---- keys and tokens made by openssl
tmp = tempfile.mkdtemp()
def ossl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, check=True, capture_output=True).stdout

def der_to_raw(der, size):
    # ECDSA-Sig-Value to R || S (RFC 7518 section 3.4)
    assert der[0] == 0x30
    i = 2 if der[1] < 0x80 else 2 + (der[1] & 0x7F)
    out = b""
    for _ in range(2):
        assert der[i] == 2
        n = der[i + 1]
        v = der[i + 2 : i + 2 + n].lstrip(b"\0")
        out += v.rjust(size, b"\0")
        i += 2 + n
    return out

def token(alg, kid, payload, sign):
    h = {"alg": alg, "typ": "JWT"}
    if kid:
        h["kid"] = kid
    inp = b64u(json.dumps(h, separators=(",", ":")).encode()) + "." + b64u(json.dumps(payload, separators=(",", ":")).encode())
    return inp + "." + b64u(sign(inp.encode()))

claims = {"iss": "https://issuer.example", "sub": "alice", "aud": "api", "iat": 1799999000, "exp": 1800000600}

rsa_pem = os.path.join(tmp, "rsa.pem")
ossl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", rsa_pem)
put("OSSL_RSA_PKCS8", b64u(ossl("pkcs8", "-topk8", "-nocrypt", "-in", rsa_pem, "-outform", "DER")))
mod = ossl("rsa", "-in", rsa_pem, "-noout", "-modulus").decode().strip().split("=")[1]
put("OSSL_RSA_JWK", json.dumps({"kty": "RSA", "kid": "rsa-1", "n": b64u(bytes.fromhex(mod)), "e": "AQAB"}))
def rsa_sign(digest, *opts):
    def f(data):
        args = ["dgst", "-" + digest, "-sign", rsa_pem]
        for o in opts:
            args += ["-sigopt", o]
        return ossl(*args, data=data)
    return f
put("OSSL_RS256", token("RS256", "rsa-1", claims, rsa_sign("sha256")))
put("OSSL_RS384", token("RS384", "rsa-1", claims, rsa_sign("sha384")))
put("OSSL_RS512", token("RS512", "rsa-1", claims, rsa_sign("sha512")))
put("OSSL_PS256", token("PS256", "rsa-1", claims, rsa_sign("sha256", "rsa_padding_mode:pss", "rsa_pss_saltlen:32")))
put("OSSL_PS384", token("PS384", "rsa-1", claims, rsa_sign("sha384", "rsa_padding_mode:pss", "rsa_pss_saltlen:48")))
put("OSSL_PS512", token("PS512", "rsa-1", claims, rsa_sign("sha512", "rsa_padding_mode:pss", "rsa_pss_saltlen:64")))
# a PSS signature whose salt is not as long as the hash (RFC 7518 section 3.5 fixes the length)
put("OSSL_PS256_SALT20", token("PS256", "rsa-1", claims, rsa_sign("sha256", "rsa_padding_mode:pss", "rsa_pss_saltlen:20")))

small = os.path.join(tmp, "rsa1024.pem")
ossl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", small)
mod = ossl("rsa", "-in", small, "-noout", "-modulus").decode().strip().split("=")[1]
put("OSSL_RSA1024_JWK", json.dumps({"kty": "RSA", "kid": "small", "n": b64u(bytes.fromhex(mod)), "e": "AQAB"}))

for name, curve, size, digest, alg in (("P256", "prime256v1", 32, "sha256", "ES256"), ("P384", "secp384r1", 48, "sha384", "ES384")):
    pem = os.path.join(tmp, name + ".pem")
    ossl("ecparam", "-name", curve, "-genkey", "-noout", "-out", pem)
    sec1 = ossl("ec", "-in", pem, "-outform", "DER")
    at = sec1.index(bytes([2, 1, 1, 4, size])) + 5   # ECPrivateKey: version 1, then the scalar
    put(f"OSSL_{name}_D", b64u(sec1[at : at + size]))
    spki = ossl("ec", "-in", pem, "-pubout", "-outform", "DER")
    pt = spki[-(2 * size + 1) :]
    assert pt[0] == 4
    crv = "P-256" if size == 32 else "P-384"
    put(f"OSSL_{name}_JWK", json.dumps({"kty": "EC", "kid": name.lower(), "crv": crv, "x": b64u(pt[1 : 1 + size]), "y": b64u(pt[1 + size :])}))
    put(f"OSSL_{alg}", token(alg, name.lower(), claims, lambda d, pem=pem, digest=digest, size=size: der_to_raw(ossl("dgst", "-" + digest, "-sign", pem, data=d), size)))

ed = os.path.join(tmp, "ed.pem")
ossl("genpkey", "-algorithm", "ed25519", "-out", ed)
put("OSSL_ED25519_SEED", b64u(ossl("pkey", "-in", ed, "-outform", "DER")[-32:]))
put("OSSL_ED25519_JWK", json.dumps({"kty": "OKP", "kid": "ed-1", "crv": "Ed25519", "x": b64u(ossl("pkey", "-in", ed, "-pubout", "-outform", "DER")[-32:])}))
def ed_sign(data):
    f = os.path.join(tmp, "in")
    open(f, "wb").write(data)
    return ossl("pkeyutl", "-sign", "-inkey", ed, "-rawin", "-in", f)
put("OSSL_EDDSA", token("EdDSA", "ed-1", claims, ed_sign))

# ---- PBKDF2-HMAC-SHA256 by Python's hashlib (OpenSSL's PKCS5_PBKDF2_HMAC)
def phc(pw, salt, it, n):
    dk = hashlib.pbkdf2_hmac("sha256", pw, salt, it, n)
    b = lambda x: base64.b64encode(x).rstrip(b"=").decode()
    return f"$pbkdf2-sha256$i={it}${b(salt)}${b(dk)}"
put("PY_PHC_600000", phc(b"correct horse battery staple", bytes(range(16)), 600000, 32))
put("PY_PHC_1000", phc(b"p\xc3\xa4ssword", b"0123456789abcdef", 1000, 32))
put("PY_PHC_LONG", phc(b"x" * 100, b"saltsaltsaltsalt", 1000, 64))
put("PY_PHC_NUL", phc(b"pass\0word", b"sa\0lt-sa\0lt-salt", 4096, 32))
# the inputs of RFC 6070 (which is PBKDF2-HMAC-SHA1) with SHA-256
put("PY_PBKDF2_C2", hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 2, 32).hex())
put("PY_PBKDF2_C4096", hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 4096, 32).hex())
put("PY_PBKDF2_LONG", hashlib.pbkdf2_hmac("sha256", b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 40).hex())

print("// Generated by tests/gen_vectors.py: the examples of RFC 7515, RFC 7520 and RFC 8037, keys and")
print("// tokens made by the openssl command, and PBKDF2 outputs of Python's hashlib. Do not edit.")
print()
for name, value in items:
    assert '"#' not in value
    print(f'pub const {name}: str = r#"{value}"#')
