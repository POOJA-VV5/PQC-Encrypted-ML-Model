"""
mlkem.py — ML-KEM-768 Pure-Python Implementation
=================================================
Implements ML-KEM-768 (CRYSTALS-Kyber, NIST FIPS 203) — the post-quantum
Key Encapsulation Mechanism standardised by NIST in August 2024.

Why ML-KEM beats RSA/ECDH against quantum computers:
  • RSA and ECDH are broken by Shor's algorithm (polynomial time on quantum).
  • ML-KEM is based on Module Learning With Errors (MLWE), which has no
    known quantum speedup. The best attacks remain exponential in the
    security parameter even with a quantum computer.

ML-KEM-768 parameters (NIST Level 3, ~AES-192 equivalent):
  K=3, n=256, q=3329, η₁=2, η₂=2, du=10, dv=4
  Public key: 1184 bytes | Private key: 2400 bytes | Ciphertext: 1088 bytes

NOTE: This is a pedagogical implementation for demonstration.
      Use liboqs or a hardware-backed library in production.
"""

import os
import hashlib
from typing import Tuple, List

# ── Parameters ─────────────────────────────────────────────────────────────
K    = 3
N    = 256
Q    = 3329
ETA1 = 2
ETA2 = 2
DU   = 10
DV   = 4

# ── Precomputed NTT zeta table (bit-reversed powers of 17 mod 3329) ────────
def _br7(i):
    r = 0
    for _ in range(7):
        r = (r << 1) | (i & 1)
        i >>= 1
    return r

ZETAS = [pow(17, _br7(i), Q) for i in range(128)]


# ══════════════════════════════════════════════════════════════════════════════
# Hash / XOF wrappers
# ══════════════════════════════════════════════════════════════════════════════

def _H(b):   return hashlib.sha3_256(b).digest()
def _G(b):
    d = hashlib.sha3_512(b).digest()
    return d[:32], d[32:]
def _PRF(eta, sigma, n):
    return hashlib.shake_256(sigma + bytes([n])).digest(64 * eta)
def _XOF(rho, i, j):
    return hashlib.shake_128(rho + bytes([i, j])).digest(672)


# ══════════════════════════════════════════════════════════════════════════════
# NTT (Cooley-Tukey, Kyber spec §2.3 / Algorithm 9-10 FIPS 203)
# ══════════════════════════════════════════════════════════════════════════════

def _ntt(f: List[int]) -> List[int]:
    f = list(f)
    k = 1; l = 128
    while l >= 2:
        for start in range(0, 256, 2 * l):
            z = ZETAS[k]; k += 1
            for j in range(start, start + l):
                t = z * f[j + l] % Q
                f[j + l] = (f[j] - t) % Q
                f[j]     = (f[j] + t) % Q
        l >>= 1
    return f

def _intt(f: List[int]) -> List[int]:
    f = list(f)
    k = 127; l = 2
    while l <= 128:
        for start in range(0, 256, 2 * l):
            z = ZETAS[k]; k -= 1
            for j in range(start, start + l):
                t        = f[j]
                f[j]     = (t + f[j + l]) % Q
                f[j + l] = (z * (f[j + l] - t)) % Q
        l <<= 1
    inv128 = pow(128, -1, Q)   # = 3303
    return [x * inv128 % Q for x in f]

def _poly_mul_ntt(f: List[int], g: List[int]) -> List[int]:
    """Pointwise multiplication using degree-1 base case."""
    h = [0] * 256
    for i in range(64):
        z  = ZETAS[64 + i]
        nz = (-z) % Q
        a0, a1 = f[4*i],   f[4*i+1]
        a2, a3 = f[4*i+2], f[4*i+3]
        b0, b1 = g[4*i],   g[4*i+1]
        b2, b3 = g[4*i+2], g[4*i+3]
        h[4*i]   = (a0*b0 + a1*b1*z)  % Q
        h[4*i+1] = (a0*b1 + a1*b0)    % Q
        h[4*i+2] = (a2*b2 + a3*b3*nz) % Q
        h[4*i+3] = (a2*b3 + a3*b2)    % Q
    return h

def _poly_add(a, b): return [(x+y)%Q for x,y in zip(a,b)]
def _poly_sub(a, b): return [(x-y)%Q for x,y in zip(a,b)]


# ══════════════════════════════════════════════════════════════════════════════
# Sampling
# ══════════════════════════════════════════════════════════════════════════════

def _sample_ntt(stream: bytes) -> List[int]:
    a = []; j = 0
    while len(a) < N and j + 2 < len(stream):
        b0 = stream[j]; b1 = stream[j+1]; b2 = stream[j+2]; j += 3
        d1 = b0 | ((b1 & 0xF) << 8)
        d2 = (b1 >> 4) | (b2 << 4)
        if d1 < Q: a.append(d1)
        if d2 < Q and len(a) < N: a.append(d2)
    return a + [0] * (N - len(a))

def _cbd(eta: int, data: bytes) -> List[int]:
    bits = []
    for byte in data[:64*eta]:
        for i in range(8): bits.append((byte >> i) & 1)
    f = []
    for i in range(N):
        a = sum(bits[2*eta*i + j]     for j in range(eta))
        b = sum(bits[2*eta*i + eta + j] for j in range(eta))
        f.append((a - b) % Q)
    return f


# ══════════════════════════════════════════════════════════════════════════════
# Encode / Decode
# ══════════════════════════════════════════════════════════════════════════════

def _encode(f: List[int], l: int) -> bytes:
    bits = []
    for x in f:
        v = round(x * (1 << l) / Q) % (1 << l)
        for i in range(l): bits.append((v >> i) & 1)
    out = bytearray(len(bits) // 8)
    for i, b in enumerate(bits): out[i//8] |= b << (i%8)
    return bytes(out)

def _decode(data: bytes, l: int) -> List[int]:
    bits = []
    for byte in data:
        for i in range(8): bits.append((byte >> i) & 1)
    f = []
    for i in range(N):
        v = sum(bits[l*i + j] << j for j in range(l))
        f.append(round(v * Q / (1 << l)) % Q)
    return f

def _encode12(f: List[int]) -> bytes:
    out = bytearray(384)
    for i in range(128):
        a = f[2*i]; b = f[2*i+1]
        out[3*i]   = a & 0xFF
        out[3*i+1] = ((a >> 8) & 0xF) | ((b & 0xF) << 4)
        out[3*i+2] = (b >> 4) & 0xFF
    return bytes(out)

def _decode12(data: bytes) -> List[int]:
    f = []
    for i in range(128):
        lo = data[3*i]; mi = data[3*i+1]; hi = data[3*i+2]
        f.append(lo | ((mi & 0xF) << 8))
        f.append((mi >> 4) | (hi << 4))
    return f

def _enc_vec12(v): return b"".join(_encode12(p) for p in v)
def _dec_vec12(b): return [_decode12(b[384*i:384*(i+1)]) for i in range(K)]
def _enc_vec(v,l): return b"".join(_encode(p, l) for p in v)
def _dec_vec(b,l):
    sz = N*l//8
    return [_decode(b[sz*i:sz*(i+1)], l) for i in range(K)]


# ══════════════════════════════════════════════════════════════════════════════
# Matrix helpers
# ══════════════════════════════════════════════════════════════════════════════

def _expand_A(rho: bytes, transpose: bool = False):
    A = [[None]*K for _ in range(K)]
    for i in range(K):
        for j in range(K):
            ii, jj = (j, i) if transpose else (i, j)
            A[i][j] = _sample_ntt(_XOF(rho, ii, jj))
    return A

def _mat_vec(A, v):
    res = []
    for row in A:
        acc = [0]*N
        for a, x in zip(row, v):
            acc = _poly_add(acc, _poly_mul_ntt(a, x))
        res.append(acc)
    return res

def _dot(a, b):
    acc = [0]*N
    for x, y in zip(a, b):
        acc = _poly_add(acc, _poly_mul_ntt(x, y))
    return acc


# ══════════════════════════════════════════════════════════════════════════════
# ML-KEM-768 Public API
# ══════════════════════════════════════════════════════════════════════════════

def keygen() -> Tuple[bytes, bytes]:
    """
    Generate a key pair.
    Returns (encapsulation_key / public_key, decapsulation_key / private_key).
    Sizes: ek=1184 bytes, dk=2400 bytes.
    """
    d = os.urandom(32)
    rho, sigma = _G(d + bytes([K]))

    A = _expand_A(rho)

    s_hat = [_ntt(_cbd(ETA1, _PRF(ETA1, sigma, i)))   for i in range(K)]
    e_hat = [_ntt(_cbd(ETA1, _PRF(ETA1, sigma, K+i))) for i in range(K)]

    t_hat = [_poly_add(_mat_vec(A, s_hat)[i], e_hat[i]) for i in range(K)]

    ek = _enc_vec12(t_hat) + rho
    dk = _enc_vec12(s_hat) + ek + _H(ek) + os.urandom(32)
    return ek, dk


def encapsulate(ek: bytes) -> Tuple[bytes, bytes]:
    """
    Encapsulate a shared secret under the public key.
    Returns (ciphertext 1088 bytes, shared_secret 32 bytes).
    """
    t_hat = _dec_vec12(ek[:K*384])
    rho   = ek[K*384:]

    A_T = _expand_A(rho, transpose=True)

    m    = os.urandom(32)
    K_bar, r = _G(m + _H(ek))

    r_hat = [_ntt(_cbd(ETA1, _PRF(ETA1, r, i)))   for i in range(K)]
    e1    = [    (_cbd(ETA2, _PRF(ETA2, r, K+i))) for i in range(K)]
    e2    =      _cbd(ETA2, _PRF(ETA2, r, 2*K))

    u = [_poly_add(_intt(_mat_vec(A_T, r_hat)[i]), e1[i]) for i in range(K)]

    # Message encode: 0 → 0, 1 → round(q/2)
    mu = [round(((m[i//8] >> (i%8)) & 1) * Q / 2) % Q for i in range(N)]

    v = _poly_add(_poly_add(_intt(_dot(t_hat, r_hat)), e2), mu)

    return _enc_vec(u, DU) + _encode(v, DV), K_bar


def decapsulate(dk: bytes, ct: bytes) -> bytes:
    """
    Decapsulate to recover the shared secret.
    Returns shared_secret 32 bytes.
    """
    s_hat = _dec_vec12(dk[:K*384])
    ek    = dk[K*384: K*384 + K*384 + 32]
    H_ek  = dk[K*384 + K*384 + 32: K*384 + K*384 + 64]
    z     = dk[K*384 + K*384 + 64:]

    c1_len = K * N * DU // 8
    u = _dec_vec(ct[:c1_len], DU)
    v = _decode(ct[c1_len:], DV)

    # Compute w = v - s^T * NTT(u)
    su = _intt(_dot(s_hat, [_ntt(ui) for ui in u]))
    w  = _poly_sub(v, su)

    # Recover message bits
    m_bytes = bytearray(32)
    for i in range(N):
        bit = round(w[i] * 2 / Q) % 2
        m_bytes[i//8] |= bit << (i%8)

    K_bar, _ = _G(bytes(m_bytes) + H_ek)
    return K_bar
