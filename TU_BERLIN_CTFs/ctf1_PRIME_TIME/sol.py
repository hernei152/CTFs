# PRIME TIME

from pwn import * 
io = remote("ctf.sect.tu-berlin.de", 10100)
context.log_level = 'debug'

io.recvline()
prime = int(io.recvuntil(b'?').split(b' ')[-1].split(b'?')[0])
while prime:
    print(prime)

    def next_prime(n):
        while True:
            n += 1
            is_prime = True
            for i in range(2, n//2):
                if n % i == 0:
                    is_prime = False
                    break
            if is_prime:
                return n
            
    next = next_prime(prime)
    print(next)
    io.sendline(str(next).encode())
    prime = int(io.recvuntil(b'?').split(b' ')[-1].split(b'?')[0])

io.interactive()