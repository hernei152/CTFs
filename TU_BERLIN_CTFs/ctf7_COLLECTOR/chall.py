from Crypto.PublicKey import RSA
from Crypto.Util.number import bytes_to_long, long_to_bytes
from hashlib import sha256
import random

from secret import flag

# Parameters
N = 2048
hLen = 256 #denotes the length in octets of the hash function output

def MGF(seed, length): #Mask Generation Function
	random.seed(seed)
	return [random.randint(0,255) for _ in range(length)]

def pad(stream, bitlength, tag = b''):
	seed = sha256(stream).digest() #Hashes the stream (flag) to create a seed
	DB = sha256(tag).digest() + b'\x00' * ((bitlength - 16 - 2*hLen) // 8 - len(stream)) + b'\x01' + stream #DB: Data Block 
	#DB = h(tag) + 0x00 * (190 - len(flag)) + 0x01 + flag
	mask = MGF(seed, len(DB))
	maskedDB = [DB[i] ^ mask[i] for i in range(len(DB))]
	seedmask = MGF(bytes_to_long(bytes(maskedDB)), hLen // 8) #the seed is masked with maskedDB used as seed
	masked_seed = [seed[i] ^ seedmask[i] for i in range(hLen // 8)]
	EM = [0] + masked_seed + maskedDB
	return bytes(EM)

key = RSA.generate(N, e = (1<<(1<<random.randint(0,4))) + 1)
msg = pad(flag, N)
cipher = pow(bytes_to_long(msg), key.e, key.n)
print(key.publickey().export_key())
print(hex(cipher))

