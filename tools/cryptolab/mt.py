"""MT19937 untemper/twist/predict 工具(已金丝雀验证)。"""
def unshift_right(v, s):
    x = v
    for _ in range(32 // s + 1):
        x = v ^ (x >> s)
    return x & 0xffffffff

def unshift_left(v, s, m):
    x = v
    for _ in range(32 // s + 1):
        x = v ^ ((x << s) & m)
    return x & 0xffffffff

def untemper(v):
    v = unshift_right(v, 18)
    v = unshift_left(v, 15, 0xefc60000)
    v = unshift_left(v, 7, 0x9d2c5680)
    v = unshift_right(v, 11)
    return v

def temper(y):
    y ^= y >> 11
    y ^= (y << 7) & 0x9d2c5680
    y ^= (y << 15) & 0xefc60000
    y ^= y >> 18
    return y & 0xffffffff

def twist(mt):
    mt = list(mt)
    for i in range(624):
        y = (mt[i] & 0x80000000) | (mt[(i+1) % 624] & 0x7fffffff)
        mt[i] = mt[(i+397) % 624] ^ (y >> 1) ^ (0x9908b0df if y & 1 else 0)
    return mt

def words_of(b):
    return [int.from_bytes(b[i:i+4], 'little') for i in range(0, len(b), 4)]

def words_of_be(b):
    return [int.from_bytes(b[i:i+4], 'big') for i in range(0, len(b), 4)]
