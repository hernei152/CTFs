#COLLECTOR

from pwn import * 
from Crypto.PublicKey import RSA #pip install pycryptodome
from Crypto.Util.number import bytes_to_long, long_to_bytes
from sympy import integer_nthroot
import math
import random

modulis = []
ciphers = []
NUM_MSGS = 3
hLen = 256

while len(modulis) < NUM_MSGS:
    io = remote("ctf.sect.tu-berlin.de", 10005)
    pub_key = io.recvline()
    c = io.recvline()
    pub_key = RSA.importKey(pub_key.decode()[2:-2].replace("\\n","\n"))
    n = pub_key.n
    e = pub_key.e
    print(e)
    if e == NUM_MSGS:
        modulis.append(n)
        ciphers.append(c)
    io.close()

def crt(modulis, rests):
    big_m = 1
    for m in modulis:
        big_m *= m
    big_mi = [big_m // m for m in modulis]
    invs = []
    for i in range(len(modulis)):
        invs.append(pow(big_mi[i], -1, modulis[i]))
    sol = 0
    for i in range(len(modulis)):
        sol = (sol + int(rests[i]) * big_mi[i] * invs[i]) % big_m
    return sol

def MGF(seed, length): #Mask Generation Function
	random.seed(seed)
	return [random.randint(0,255) for _ in range(length)]

def unpad():
    EM = b'\x00' + padded_msg
    masked_seed = EM[1: (hLen//8) + 1]
    maskedDB = EM[(hLen//8) + 1:]
    seedmask = MGF(bytes_to_long(maskedDB), hLen//8)
    seed = bytes([masked_seed[i] ^ seedmask[i] for i in range(hLen//8)])
    DBmask = MGF(seed, len(maskedDB))
    DB = [maskedDB[i] ^ DBmask[i] for i in range(len(maskedDB))]
    flag_index = bytes(DB).find(b'\x01')
    return bytes(DB[flag_index + 1:])

num_ciphers = [int(c.strip(), 16) for c in ciphers]
m_pow_e = crt(modulis, num_ciphers)
m, exact = integer_nthroot(m_pow_e, NUM_MSGS)
if exact:
    padded_msg = long_to_bytes(m)
    flag = unpad()


    


