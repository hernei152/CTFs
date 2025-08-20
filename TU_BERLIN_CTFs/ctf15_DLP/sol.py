from Crypto.Util.number import long_to_bytes, bytes_to_long

reader = open("output.txt", "r")
lines = reader.readlines()
g = int(lines[0].strip())
p = int(lines[1].strip())
y = int(lines[2].strip())

x = (y * pow(g, -1, p)) % p
flag = long_to_bytes(x).decode().strip()