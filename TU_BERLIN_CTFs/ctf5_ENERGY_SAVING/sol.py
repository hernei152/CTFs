#ENERGY SAVING

import math
from Crypto.PublicKey import RSA
from Crypto.Util.number import bytes_to_long, long_to_bytes

def get_priv_key():
    with open("ctf5/privkey.pem", "r") as f:
        return RSA.import_key(f.read())
    

def get_addition_chain(d: int, pows: list, limit = 120):
    lower_pow = math.floor(math.log2(d)) #2043
    lower_dist = d - 2**lower_pow
    if lower_dist > 2**limit:
        pows.append(lower_pow)
        return get_addition_chain(lower_dist, pows)
    else:
        return lower_dist
    
def main():
    priv_key = get_priv_key()
    d = priv_key.d
    print(len(bin(priv_key.n)))


main()