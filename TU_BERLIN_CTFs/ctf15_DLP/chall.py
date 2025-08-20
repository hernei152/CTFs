from Crypto.Util.number import getStrongPrime, bytes_to_long
import random
from group import * 

flag = bytes_to_long(open('flag.txt','r').read().encode())

p = getStrongPrime(1024)
G = Group(p)
g = GroupElem(G, random.randint(0,p))
DLP_challenge = g**flag
print(g)
print(p)
print(DLP_challenge)
