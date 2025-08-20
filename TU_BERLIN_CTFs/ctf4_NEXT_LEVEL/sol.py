#NEXT LEVEL

from decimal import Decimal, getcontext
from pwn import * 
from Crypto.Util import number
from Crypto.Util.number import long_to_bytes

getcontext().prec = 1000
io = remote("ctf.sect.tu-berlin.de", 10001)
context.log_level = 'debug'

n = Decimal(io.recvline().decode().strip())
cipher = io.recvline()

def nextprime(n):
	p = n
	while True:
		if number.isPrime(p := p+1): return p

def previousprime(n):
	p = n
	while True:
		if number.isPrime(p := p-1): return p

def get_p_q_r(n):
    n_croot =  int(n ** (Decimal(1) / 3))
    guess = nextprime(n_croot)
    r, p, q = 0, 0, 0
    if n % guess == 0:
        p = guess
        q = nextprime(p)
        r = previousprime(p)
        if p*q*r == n:
            return p, q, r
        
def get_phi(p, q, r):
    return (p-1)*(q-1)*(r-1)
            
p, q, r = get_p_q_r(n)
phi = get_phi(p, q, r)
e = 0x10001
d = pow(e, -1, phi)
flag = pow(int(cipher), d, n)
flag = long_to_bytes(int(flag))
print(flag.decode())






        