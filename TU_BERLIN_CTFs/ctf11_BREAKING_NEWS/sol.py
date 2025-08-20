from Crypto.PublicKey import RSA
from Crypto.Util.number import bytes_to_long, long_to_bytes
from Crypto.Cipher import PKCS1_OAEP
import sympy
from binascii import unhexlify
import math
import random
from fractions import Fraction
from tqdm import tqdm

key1 = RSA.import_key(open('key1.pem','rb').read())
key2 = RSA.import_key(open('key2.pem','rb').read())

c1, c2 = 0, 0
with open('ciphers') as f:
    lines = f.readlines()
    ciphers = [bytes_to_long(unhexlify(c.replace('\n',''))) for c in lines]
    c1 = ciphers[0]
    c2 = ciphers[1]

def get_cont_frac_expansion(a,b, res: list):
    if b != 0:
        res.append(a//b)
        return get_cont_frac_expansion(b, a % b, res)


res = []
get_cont_frac_expansion(key1.e,key1.n, res)
fracs = [Fraction(res[0], 1)]
for i in range(1, len(res) - 1):
    frac = Fraction(res[i-1] + Fraction(1, res[i]))
    for j in range(i-2, -1, -1): 
        frac = Fraction(res[j] + Fraction(1, frac))
    fracs.append(frac)

d1 = 0
for frac in fracs:
    exp = key1.e * frac.denominator
    if pow(2, exp, key1.n) == 2:
        d1 = frac.denominator
        break

def two_multiplicity(x):
    return (x & -x).bit_length() - 1 #isolates the lowest set bit, which corresponds to the smallest power of 2 in the factorization

def factor_n_knwon_d(e, d, n):
    aux = (e*d) - 1
    s = two_multiplicity(aux)
    print(f"s: {s}")
    k = aux//pow(2,s)
    print(f"k: {k}")
    for i in tqdm(range(10)):
        a = random.randint(0,n)
        if math.gcd(a,n) > 1:
            return math.gcd(a,n)
        x = pow(a, k, n)
        for i in range(0, s-1):
            x = pow(x, 2, n)
            if math.gcd(x - 1, n) not in [1,n]:
	            return math.gcd(x -1, n) #We got a prime factor (p or q)!



p = factor_n_knwon_d(key1.e, d1, key1.n)
q = key1.n // p
phi = (p-1)*(q-1)
private_key1 = RSA.construct((key1.n, key1.e, d1, p, q))
cryptor = PKCS1_OAEP.new(private_key1)
m1 = cryptor.decrypt(long_to_bytes(c1))

d2 = pow(key2.e, -1, phi)
private_key2 = RSA.construct((key2.n, key2.e, d2, p, q))
cryptor = PKCS1_OAEP.new(private_key2)
m2 = cryptor.decrypt(long_to_bytes(c2))

flag = m1.decode() + m2.decode()
print(flag)