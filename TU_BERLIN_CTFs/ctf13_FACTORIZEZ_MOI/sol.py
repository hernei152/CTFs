from math import ceil, isqrt, sqrt
from Crypto.Util.number import bytes_to_long, long_to_bytes

def get_info():
    with open("output", "r") as f:
        lines = f.readlines()
        lines = [int(line.split("=")[1].strip()) for line in lines]
        return lines[0], lines[1], lines[2]

n, e, c = get_info()

def fermat_factorization(n):
    m = isqrt(n) + 1
    for i in range(n):
        delta_i = isqrt((m+i)**2 - n)
        if delta_i**2 == ((m+i)**2 - n): 
            p = m+i - delta_i
            return p

p = fermat_factorization(n)
q = n//p
phi = (p-1)*(q-1)
d = pow(e, -1, phi)
m = pow(c, d, n)
msg = long_to_bytes(m).decode()