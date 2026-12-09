#!/usr/bin/env python3
"""scrypt (RFC 7914) written out: Salsa20/8, BlockMix and ROMix in Python, with hashlib only for
the PBKDF2-HMAC-SHA256 around them. It shares no scrypt code with a crypto library, so a PHC
string it prints is an independent check of auth.password's (tests/password_scrypt_test.ei).

    python3 tests/scrypt_ref.py <password> <salt> <ln> <r> <p>

Slow: a second for ln = 10 with r = 8. It first checks itself against the first vector of
RFC 7914 section 12.
"""
import hashlib, struct, base64, sys
M = 0xffffffff
def rotl(a, b): return ((a << b) & M) | (a >> (32 - b))
def salsa(b):
    x = list(struct.unpack('<16I', b)); z = x[:]
    def qr(a, b_, c, d):
        z[b_] ^= rotl((z[a] + z[d]) & M, 7); z[c] ^= rotl((z[b_] + z[a]) & M, 9)
        z[d] ^= rotl((z[c] + z[b_]) & M, 13); z[a] ^= rotl((z[d] + z[c]) & M, 18)
    for _ in range(4):
        qr(0, 4, 8, 12); qr(5, 9, 13, 1); qr(10, 14, 2, 6); qr(15, 3, 7, 11)
        qr(0, 1, 2, 3); qr(5, 6, 7, 4); qr(10, 11, 8, 9); qr(15, 12, 13, 14)
    return struct.pack('<16I', *[(a + c) & M for a, c in zip(x, z)])
def blockmix(B, r):
    X = B[-64:]; Y = []
    for i in range(2 * r):
        X = salsa(bytes(a ^ c for a, c in zip(X, B[64 * i:64 * i + 64]))); Y.append(X)
    return b''.join(Y[0::2] + Y[1::2])
def romix(B, N, r):
    V = []; X = B
    for _ in range(N): V.append(X); X = blockmix(X, r)
    for _ in range(N):
        j = struct.unpack('<Q', X[-64:-56])[0] % N
        X = blockmix(bytes(a ^ c for a, c in zip(X, V[j])), r)
    return X
def scrypt(P, S, N, r, p, dklen):
    B = hashlib.pbkdf2_hmac('sha256', P, S, 1, p * 128 * r)
    B = b''.join(romix(B[i * 128 * r:(i + 1) * 128 * r], N, r) for i in range(p))
    return hashlib.pbkdf2_hmac('sha256', P, B, 1, dklen)
b = lambda x: base64.b64encode(x).rstrip(b'=').decode()
assert scrypt(b'', b'', 16, 1, 1, 64).hex().startswith('77d6576238657b203b19ca42c18a0497')
pw, salt, ln, r, p = sys.argv[1].encode(), sys.argv[2].encode(), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
print(f"$scrypt$ln={ln},r={r},p={p}${b(salt)}${b(scrypt(pw, salt, 2**ln, r, p, 32))}")
