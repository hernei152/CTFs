from Crypto.PublicKey import RSA
from Crypto.Util.number import bytes_to_long, long_to_bytes
import sympy

key1 = RSA.import_key(open('key1.pem','rb').read())
key2 = RSA.import_key(open('key2.pem','rb').read())

c1, c2 = 0, 0
with open('ciphers') as f:
    lines = f.readlines()
    ciphers = [int(c) for c in lines]
    c1 = ciphers[0]
    c2 = ciphers[1]

def EEA(a, b):
    if b == 0:
        return (1, 0, a)
    else:
        x1, y1, gcd = EEA(b, a % b)
        x = y1
        y = x1 - (a // b) * y1
        return (x, y, gcd)

s, t, gcd = EEA(key1.e, key2.e)
c1_inv = pow(c1, -1, key1.n)
part1 = pow(c1_inv, abs(s), key1.n)
part2 = pow(c2, t, key1.n)
flag_pow_gcd = (part1*part2) % key1.n
root = sympy.integer_nthroot(flag_pow_gcd, gcd)
flag = long_to_bytes(root[0])