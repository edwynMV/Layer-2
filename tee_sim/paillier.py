"""Paillier minimale (solo per il token omomorfo del nonce).

Nel progetto vero si usa l'implementazione già scritta per il watermarking:
basta passarla a TEESimulator(paillier=...) al posto di questa.
"""
import math
import secrets



def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int) -> int:
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(c):
            return c


class Paillier:
    def __init__(self, bits: int = 1024):
        p = _gen_prime(bits // 2)
        q = _gen_prime(bits // 2)
        while q == p:
            q = _gen_prime(bits // 2)
        self.n = p * q
        self.n2 = self.n * self.n
        self.g = self.n + 1
        self.lam = math.lcm(p - 1, q - 1)
        self.mu = pow(self.lam, -1, self.n)

    def encrypt(self, m: int) -> int:
        while True:
            r = secrets.randbelow(self.n - 1) + 1
            if math.gcd(r, self.n) == 1:
                break
        return (pow(self.g, m, self.n2) * pow(r, self.n, self.n2)) % self.n2

    def decrypt(self, c: int) -> int:
        u = pow(c, self.lam, self.n2)
        return ((u - 1) // self.n * self.mu) % self.n

    def add(self, c1: int, c2: int) -> int:
        return (c1 * c2) % self.n2
