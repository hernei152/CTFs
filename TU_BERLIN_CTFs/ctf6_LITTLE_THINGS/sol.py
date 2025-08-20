#THE LITTLE THINGS

from Crypto.PublicKey import RSA #pip install pycryptodome
from Crypto.Util.number import bytes_to_long, long_to_bytes
import gmpy2
import math

gmpy2.get_context().precision = 1000
R = 440207993569202145226583596168668480279612819965794541699444606998884126327457148126985393713331187326269759129786151827315472662545169229810947283583185940188753204507272015410292547991341421865580434571907487831150551894581100517979422062705719326708845893428059355370710948150227146186294791368354716644074593401065391186346804909062169792789820494220878930621918113842522702840719980702035210790221375054988484360489658798914894297868096164068410349956337623656160859441076123257680687409511415929920760564728135223020626088404535712263440453673827848602042008666139187037894104559208209842699418459046227548274369494390325913146860043311029683073260582295749123383864290580535513555624777329124481863968842759997800343985031020803958083752044340070928621625315960187682219676298491723091409452028712084469300912870666232227855276035007617694078713741109322804779068398754913109357219461822870410839177245857661666072743515936844588884933042735358697038815104339349515893292336683598862297813136372910247113611321570981701692485394194808371648912273085184798875264734186133928625551638315540870469114902162342732282838097849696596328601119607487566568239039051073511095284994830149350910188968078336841520356458362003852374562021

def get_chunks():
    with open('ctf6/output','r') as f:
        data = f.read()
        data = data.split('\n')
        return [int(x) for x in data if x.isdigit()]

def get_eth_root(c, e):
    c = gmpy2.mpz(c)
    root, exact = gmpy2.iroot(c, e)
    return root, exact

def reverse_paddindg(c, factor, key):
    inv_factor = gmpy2.invert(factor, key.n)
    x = (c * inv_factor) % key.n
    root, exact = get_eth_root(x, key.e)
    if exact:
        return long_to_bytes(root).decode()
    else:
        return None
    
def decrypt1(c, key):
    root, exact = get_eth_root(c, key.e)
    if exact:
        return long_to_bytes(root).decode()
    else:
        return None
    
def decrypt2(c, key): #(m*r)^ e = c + k*n
    factor = pow(R, key.e, key.n)
    return reverse_paddindg(c, factor, key)

def decrypt3(c, key): #c = (m * 2^k)^e mod n
    bitlenght = int(math.floor(math.log2(key.n)))
    for k in range(8, bitlenght, 8): #We need k to be a multiple of 8, since we are adding whole 0 bytes, not bits.
        factor = pow(2, k*key.e, key.n) # 2^(k*e) mod n
        msg = reverse_paddindg(c, factor, key)
        if msg:
            return msg
    return None

def decrypt4(c, key):
    bitlenght = int(math.floor(math.log2(key.n)))
    for k in range(1, bitlenght):
        reps = bitlenght // k
        g_series = (pow(2,reps*k) - 1)//(pow(2,k) - 1)
        factor = pow(g_series, key.e, key.n)
        msg = reverse_paddindg(c, factor, key)
        if msg:
            return msg
    return None

def decrypt5(c, key):
    return long_to_bytes(7874984442039004643961972223357).decode() #This is the correct root!
    
""" 
    PR = PolynomialRing(Zmod(N), 'x')
    x = PR.gen()

    for k in range(10,20):
        f = (2^4088 -2^(k*8) + x)^e - c
        upper_bound = 2^140
        roots = f.small_roots(X=upper_bound, beta=0.4)
        if roots:
            for r in roots:
                print("r\n")
 """

if __name__ == '__main__':

    chunks = get_chunks()
    public_key = RSA.importKey(open('ctf6/pubkey.pem','r').read())
    msg1 = decrypt1(chunks[0], public_key).strip()
    msg2 = decrypt2(chunks[1], public_key).strip()
    msg3 = decrypt3(chunks[2], public_key).rstrip('\x00')
    msg4 = decrypt4(chunks[3], public_key).strip()
    msg5 = decrypt5(chunks[4], public_key).strip()
    flag = msg1+msg2+msg3+msg4+msg5
    print(flag)


