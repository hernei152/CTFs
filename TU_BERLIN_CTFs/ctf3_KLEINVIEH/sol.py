#KLEINVIEH

import math
import numpy as np
from Crypto.Util.number import long_to_bytes
from decimal import Decimal, getcontext

getcontext().prec = 100

def get_info():
    with open("ctf3/out.txt", "r") as f:
        lines = f.readlines()
        lines = [line.strip() for line in lines]
        lines = [line.split('=') for line in lines]
        n = int(lines[0][1])
        c = int(lines[1][1])
        strange = int(lines[2][1])
        return n, c, strange
    
def get_phi(n, strange):
    #strange = ((p+q)-1)^2 mod n
    for k in range(1,20):
        num = strange + k * n
        x = math.isqrt(num)
        if x * x == num:
            return n - x

def main():
    n, c, strange = get_info()
    phi = get_phi(n, strange)
    print(f"PHI: {phi}")
    e = 65537
    d = pow(e, -1, phi)
    flag = pow(c, d, n)
    flag = long_to_bytes(flag)
    flag = flag.decode()
    print(flag)

main()
