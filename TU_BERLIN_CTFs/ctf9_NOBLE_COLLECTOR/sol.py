#NOBLE COLLECTOR

from pwn import * 
from Crypto.PublicKey import RSA #pip install pycryptodome
from Crypto.Util.number import bytes_to_long
from sympy import integer_nthroot
import math
import random

prefixes = []
modulis = []
ciphers = []
NUM_MSGS = 3

while len(modulis) < NUM_MSGS:
    io = remote("ctf.sect.tu-berlin.de", 10006)
    name = io.recvline().decode().replace("Invitation for ","")
    
    prefix = 'Dear ' + name
    pub_key = io.recvline()
    c = io.recvline()
    pub_key = RSA.importKey(pub_key.decode()[2:-2].replace("\\n","\n"))
    n = pub_key.n
    e = pub_key.e
    if e == NUM_MSGS:
        prefixes.append(prefix)
        modulis.append(n)
        ciphers.append(c)
    io.close()

num_ciphers = [int(c.decode().strip().replace('0x', ''), 16) for c in ciphers]
prefixes_long = [bytes_to_long(p.strip().encode()) for p in prefixes]
N = 1
for ni in modulis:
    N *= ni
 
#'Dear ' + name = prefix
# fi(x) = 2^((len(x)*8)) * bytes_to_long(prefix.encode()) + x
# gi(x) = fi(x)^e - ci
# gi(x) = (2^((len(x)*8)) * bytes_to_long(prefix.encode()) + x)^e - ci
# s = (bytes_to_long(prefix.encode()))
# gi(x) = (2^(len(x)*8) * s + x)^e - ci
# gi(x) = (2^(len(x)*8) * s + x)^3 - ci   Assume e = 3
# k = 2^(len(x)*8) * s
# gi(x) = (k + x)^3 - ci 


for z in range(15, 60): #Brute forcing message len
    L = z*8
    k_i = [pow(2,L) * s_i for s_i in prefixes_long]
    
"""     
    N = prod(modulis)
    P.<x> = PolynomialRing(Zmod(N), 'x')

    G = 0
    for i in range(len(modulis)):
        Ni = modulis[i]
        Mi = N // Ni
        ti = inverse_mod(Mi, Ni)
        Ti = Mi * ti % N
        gi = (k_i[i] + x)**3 - ciphers[i]
        G += gi * Ti

    roots = G.small_roots(X=2^L, beta=0.4)
    if roots:
        print(roots)
    else:
        print("No roots found. Adjust parameters.") 
"""




