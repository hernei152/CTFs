from Crypto.Util.number import bytes_to_long, long_to_bytes
from Crypto.PublicKey import RSA
import random
import math
from tqdm import tqdm
from sympy import factorint
from pwn import *
from itertools import combinations
sys.set_int_max_str_digits(10000)


pub_key = RSA.importKey(open('pubkey.pem','r').read())
target_msg = b'I love cookies.'
target_long = bytes_to_long(target_msg)


factors = factorint(target_long)
prime_factors = [int(k) for k, _ in factors.items()] #Since each has multiplicity 1, we only store the dict keys.


def partitions(set_):
    if not set_:
        return [[]]
    first, rest = set_[0], set_[1:]
    result = []
    for partition in partitions(rest):
        # Option 1: put `first` in a new group
        result.append([[first]] + partition)
        # Option 2: add `first` to an existing group
        for i in range(len(partition)):
            new_partition = [group[:] for group in partition]
            new_partition[i].append(first)
            # sort each group so that [2,3] == [3,2]
            new_partition[i].sort()
            # avoid duplicates
            if new_partition not in result:
                result.append(new_partition)
    # normalize groups order to avoid [[2,3],[5]] vs [[5],[2,3]]
    return [sorted(p, key=lambda g: (len(g), g)) for p in result]

# Example usage
parts = partitions(prime_factors)

new_parts = []
for part in parts:
    new_part = []
    for sub_group in part:
        prod = math.prod(sub_group)
        new_part.append(prod)
    new_parts.append(new_part)

def contains_control_chars(long):
    return any([byte < 32 for byte in long_to_bytes(long)])

def filter_partitions(parts):
    filtered = []
    for part in parts:
        if all([not contains_control_chars(long) for long in part]):
            filtered.append(part)
    return filtered

filtered_parts = filter_partitions(new_parts)
m1, m2 = [long_to_bytes(x) for x in filtered_parts[0]]
m1 = b'1:' + m1
m2 = b'1:' + m2

io = remote("ctf.sect.tu-berlin.de", 10008)

io.recvline()
io.recvline()
io.recvline()
io.recvline()

io.sendline(m1)
s1 = int(io.recvline().decode().strip())

io.recvline()
io.recvline()
io.recvline()
io.recvline()

io.sendline(m2)
s2 = int(io.recvline().decode().strip())

s = s1 * s2

io.recvline()
io.recvline()
io.recvline()
io.recvline()

s = b'2:' + str(s).encode() 

io.sendline(s)
flag = io.recvline()



