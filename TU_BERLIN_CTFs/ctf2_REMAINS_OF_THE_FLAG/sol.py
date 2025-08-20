#WHAT REMAINS OF THE FLAG

from Crypto.Util.number import long_to_bytes

def read_output():
    with open('ctf2/output', 'r') as f:
        lines = f.readlines()
        lines = [line.strip() for line in lines]
        lines = [line.split(',') for line in lines]
        lines = [(int(line[0]), int(line[1])) for line in lines]
        rests = [line[0] for line in lines]
        modulis = [line[1] for line in lines]
        return rests, modulis
    
def crt():
    rests, modulis = read_output()
    big_m = 1
    for m in modulis:
        big_m *= m
    big_mi = [big_m // m for m in modulis]
    invs = []
    for i in range(len(modulis)):
        invs.append(pow(big_mi[i], -1, modulis[i]))
    sol = 0
    for i in range(len(modulis)):
        sol = (sol + rests[i] * big_mi[i] * invs[i]) % big_m
    return sol

def main():
    flag = crt()
    print(flag)
    flag = long_to_bytes(flag)
    print(flag)
main()