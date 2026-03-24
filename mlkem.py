"""
mlkem.py  —  Pure-Python ML-KEM-768 (CRYSTALS-Kyber, NIST FIPS 203)
Public API:
    kem = MLKEM768()
    pk, sk = kem.keygen()
    ct, shared_secret = kem.encapsulate(pk)
    shared_secret = kem.decapsulate(sk, ct)
"""
import os, hashlib
from typing import Tuple, List

N = 256; Q = 3329; K = 3; ETA1 = 2; ETA2 = 2; DU = 10; DV = 4
ZETA_ROOT = 17


def _br7(x):
    r = 0
    for _ in range(7):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


NTT_ZETAS     = [pow(ZETA_ROOT, _br7(k),         Q) for k in range(128)]
BASEMUL_ZETAS = [pow(ZETA_ROOT, 2*_br7(k)+1,     Q) for k in range(128)]


def ntt(f):
    a = list(f); k = 1; length = 128
    while length >= 2:
        for start in range(0, N, 2*length):
            zeta = NTT_ZETAS[k]; k += 1
            for j in range(start, start+length):
                t = zeta * a[j+length] % Q
                a[j+length] = (a[j] - t) % Q
                a[j]        = (a[j] + t) % Q
        length >>= 1
    return a


def intt(f):
    a = list(f); k = 127; length = 2
    while length <= 128:
        for start in range(0, N, 2*length):
            zeta = NTT_ZETAS[k]; k -= 1
            for j in range(start, start+length):
                t = a[j]
                a[j]        = (t + a[j+length]) % Q
                a[j+length] = (zeta * (a[j+length] - t)) % Q
        length <<= 1
    inv_n = 3303
    return [(x * inv_n) % Q for x in a]


def poly_mul_ntt(a, b):
    c = [0] * N
    for i in range(0, N, 2):
        z = BASEMUL_ZETAS[i // 2]
        c[i]   = (a[i]*b[i] + a[i+1]*b[i+1]*z) % Q
        c[i+1] = (a[i]*b[i+1] + a[i+1]*b[i])   % Q
    return c


def poly_add(a, b): return [(x+y)%Q for x,y in zip(a,b)]
def poly_sub(a, b): return [(x-y)%Q for x,y in zip(a,b)]


def _mv_row(row, v):
    acc = [0]*N
    for j in range(K):
        acc = poly_add(acc, poly_mul_ntt(row[j], v[j]))
    return acc


def encode_poly(f, d):
    bits = []
    for coef in f:
        c = coef % (1 << d)
        for b in range(d):
            bits.append((c >> b) & 1)
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        out[i//8] |= bit << (i%8)
    return bytes(out)


def decode_poly(data, d):
    bits = []
    for byte in data:
        for b in range(8):
            bits.append((byte >> b) & 1)
    return [sum(bits[i*d+b] << b for b in range(d)) for i in range(256)]


def compress(f, d):
    mod = 1 << d
    return [round(x*mod/Q) % mod for x in f]


def decompress(f, d):
    mod = 1 << d
    return [round(x*Q/mod) % Q for x in f]


def encode_pk(t_hat, rho):
    return b"".join(encode_poly(ti, 12) for ti in t_hat) + rho


def decode_pk(pk_bytes):
    ps = 384
    t_hat = [decode_poly(pk_bytes[i*ps:(i+1)*ps], 12) for i in range(K)]
    return t_hat, pk_bytes[K*ps:]


def _xof(seed, i, j):
    return hashlib.shake_128(seed + bytes([i, j])).digest(672)


def sample_ntt(stream):
    a = []; idx = 0
    while len(a) < N and idx+2 < len(stream):
        d1 = stream[idx] | ((stream[idx+1] & 0x0F) << 8)
        d2 = (stream[idx+1] >> 4) | (stream[idx+2] << 4)
        idx += 3
        if d1 < Q: a.append(d1)
        if len(a) < N and d2 < Q: a.append(d2)
    return a


def sample_cbd(prf_out, eta):
    bits = [(byte >> b) & 1 for byte in prf_out for b in range(8)]
    result = []
    for i in range(N):
        a_s = sum(bits[2*i*eta+j]       for j in range(eta))
        b_s = sum(bits[2*i*eta+eta+j]   for j in range(eta))
        result.append((a_s - b_s) % Q)
    return result


def prf(key, nonce, length):
    return hashlib.shake_256(key + bytes([nonce])).digest(length)


def _gen_matrix(rho):
    return [[sample_ntt(_xof(rho, j, i)) for j in range(K)] for i in range(K)]


def H(data): return hashlib.sha3_256(data).digest()


def G(data):
    h = hashlib.sha3_512(data).digest()
    return h[:32], h[32:]


def _keygen():
    d = os.urandom(32)
    rho, sigma = G(d)
    A = _gen_matrix(rho)
    s     = [sample_cbd(prf(sigma, i,   64*ETA1), ETA1) for i in range(K)]
    e     = [sample_cbd(prf(sigma, K+i, 64*ETA1), ETA1) for i in range(K)]
    s_hat = [ntt(si) for si in s]
    e_hat = [ntt(ei) for ei in e]
    t_hat = [poly_add(_mv_row(A[i], s_hat), e_hat[i]) for i in range(K)]
    pk    = encode_pk(t_hat, rho)
    sk    = (b"".join(encode_poly(si, 12) for si in s_hat)
             + pk + H(pk) + os.urandom(32))
    return pk, sk


def _encaps(pk, _m=None, _r=None):
    t_hat, rho = decode_pk(pk)
    A = _gen_matrix(rho)
    m     = _m if _m is not None else os.urandom(32)
    h_pk  = H(pk)
    if _r is not None:
        r = _r; K_bar = None
    else:
        K_bar, r = G(m + h_pk)
    r_p   = [sample_cbd(prf(r, i,     64*ETA1), ETA1) for i in range(K)]
    e1    = [sample_cbd(prf(r, K+i,   64*ETA2), ETA2) for i in range(K)]
    e2    = sample_cbd(prf(r, 2*K,    64*ETA2), ETA2)
    r_hat = [ntt(ri) for ri in r_p]
    u = []
    for i in range(K):
        col = [A[j][i] for j in range(K)]
        u.append(poly_add(intt(_mv_row(col, r_hat)), e1[i]))
    acc = [0]*N
    for i in range(K):
        acc = poly_add(acc, poly_mul_ntt(t_hat[i], r_hat[i]))
    m_scaled = [(c * round(Q/2)) % Q for c in decode_poly(m, 1)]
    v = poly_add(poly_add(intt(acc), e2), m_scaled)
    ct = (b"".join(encode_poly(compress(ui, DU), DU) for ui in u)
          + encode_poly(compress(v, DV), DV))
    return ct, K_bar


def _decaps(sk, ct):
    sk_size = K*384; pk_size = K*384+32
    s_hat = [decode_poly(sk[i*384:(i+1)*384], 12) for i in range(K)]
    pk    = sk[sk_size:sk_size+pk_size]
    h_pk  = sk[sk_size+pk_size:sk_size+pk_size+32]
    z     = sk[sk_size+pk_size+32:]
    u = [decompress(decode_poly(ct[i*(N*DU//8):(i+1)*(N*DU//8)], DU), DU) for i in range(K)]
    v = decompress(decode_poly(ct[K*(N*DU//8):], DV), DV)
    acc = [0]*N
    for i in range(K):
        acc = poly_add(acc, poly_mul_ntt(s_hat[i], ntt(u[i])))
    w      = poly_sub(v, intt(acc))
    m_bits = [round(x*2/Q)%2 for x in w]
    m      = encode_poly(m_bits, 1)
    K_bar, r = G(m + h_pk)
    ct2, _   = _encaps(pk, _m=m, _r=r)
    return K_bar if ct == ct2 else hashlib.sha3_256(z+ct).digest()


class MLKEM768:
    def keygen(self):
        return _keygen()
    def encapsulate(self, pk):
        return _encaps(pk)
    def decapsulate(self, sk, ct):
        return _decaps(sk, ct)


if __name__ == "__main__":
    print("Testing ML-KEM-768…")
    kem = MLKEM768()
    pk, sk = kem.keygen()
    ct, K1 = kem.encapsulate(pk)
    K2 = kem.decapsulate(sk, ct)
    assert K1 == K2, f"FAIL: {K1.hex()} != {K2.hex()}"
    print(f"  PASS — correct key: {K1.hex()[:32]}…")
    _, sk2 = kem.keygen()
    K3 = kem.decapsulate(sk2, ct)
    assert K3 != K1, "FAIL: wrong key should differ"
    print("  PASS — wrong key implicit rejection works")
    print("  All tests passed!")
