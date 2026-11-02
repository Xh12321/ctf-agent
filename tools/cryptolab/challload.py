#!/usr/bin/env python3
"""challload —— 通用 chall.py 加载器(cryptolab 各工具共用)。

职责:
  * importlib 安全加载(要求 chall 有 __main__ 守卫,不会触发服务逻辑);
  * 密码类自动发现(encrypt + round_keys/expand_key/sbox/SBOX 之一,
    round_keys 常是实例属性,故按编排痕迹判);
  * sbox/pbox 三种常见暴露形式自适应(gen_sbox/gen_pbox、Challenge
    包装、模块级 SBOX/PBOX);
  * 实例构造签名自适应;
  * 密钥编排识别:k_{r+1} = boxwise_S(rotl(k_r, c)) 族,扫描 c;
  * synthetic_chall():生成合成 SPN 挑战文件——selftest 专用,走与
    实题完全相同的加载路径(顺带回归加载器本身)。**仓库 selftest
    永不依赖任何题目数据**。
"""
import importlib.util
import inspect
import random
import sys


def load_chall(path, class_name=None):
    spec = importlib.util.spec_from_file_location("chall_mod", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["chall_mod"] = mod
    spec.loader.exec_module(mod)  # 注意:须 __main__ 守卫的 chall 才安全
    cls = getattr(mod, class_name, None) if class_name else None
    if cls is None:
        for name, obj in inspect.getmembers(mod, inspect.isclass):
            if hasattr(obj, "encrypt") and (
                    hasattr(obj, "round_keys") or hasattr(obj, "expand_key")
                    or hasattr(obj, "sbox") or hasattr(obj, "SBOX")):
                cls = obj
                break
    if cls is None:
        raise SystemExit("[-] 未找到含 encrypt/round_keys 的类,用 --class 指定")
    if hasattr(mod, "gen_sbox") and hasattr(mod, "gen_pbox"):
        sbox = mod.gen_sbox(6)
        pbox = mod.gen_pbox(6, 16)
    elif hasattr(mod, "Challenge"):
        ch = mod.Challenge(6, 16, 5, 100)
        sbox, pbox = ch.spn.SBOX, ch.spn.PBOX
    elif hasattr(mod, "SBOX") and hasattr(mod, "PBOX"):
        sbox, pbox = mod.SBOX, mod.PBOX
    else:
        raise SystemExit("[-] 未找到 gen_sbox/gen_pbox|SBOX/PBOX|Challenge")
    return mod, cls, sbox, pbox


def make_instance(cls, sbox, pbox, key, rounds):
    for args in ((sbox, pbox, key, rounds), (sbox, pbox, key)):
        try:
            return cls(*args)
        except TypeError:
            continue
    raise SystemExit("[-] 构造签名不识别,请手工实例化后用库模式")


def make_sinv(sbox):
    sinv = [0] * len(sbox)
    for i, v in enumerate(sbox):
        sinv[v] = i
    return sinv


def box_slices(x, nbox, bs):
    return [(x >> (bs * i)) & ((1 << bs) - 1) for i in range(nbox)]


def detect_schedule_c(spn, bs, block):
    """识别密钥编排 k_{r+1} = boxwise_S(rotl(k_r, c)),返回 c;未识别返回 None。

    该族双射(S 与 rotl 均双射)⇒ 恢复任一轮密钥即可逆推主密钥。
    """
    rk = spn.round_keys
    SBOX = spn.SBOX if hasattr(spn, "SBOX") else spn.sbox
    sinv = make_sinv(SBOX)
    nbox = block // bs
    mask = (1 << block) - 1
    for c in range(1, block):
        ok = True
        for t in range(len(rk) - 1):
            v = 0
            for i in range(nbox):
                v |= sinv[(rk[t + 1] >> (bs * i)) & ((1 << bs) - 1)] << (bs * i)
            # k_t = rotl(SINV(k_{t+1}), block-c)
            if ((v << (block - c)) | (v >> c)) & mask != rk[t]:
                ok = False
                break
        if ok:
            return c
    return None


# ---------------- 合成 SPN 挑战(selftest 专用) ----------------

_SYN_TEMPLATE = '''"""合成 SPN 挑战(challload.synthetic_chall 生成,selftest 专用)。

形态 = 常见出题模板:ct = pt^k0; [S,P,^k]x(r-1); S; ^k_last,
密钥编排 k_{r+1}=S(rotl(k_r,ROT)),P 盒为旋转式有界扩散
(输入盒 j 的 bit i -> 输出盒 (j+i)%nbox 的 slot i,每盒 6 bit 出 6 盒)。
"""
import random

BS, NBOX, ROT = @BS@, @NBOX@, @ROT@
BLOCK = BS * NBOX


def gen_sbox(bs=BS):
    r = random.Random(@SEED@)
    s = list(range(1 << bs))
    r.shuffle(s)
    return s


def gen_pbox(bs=BS, nbox=NBOX):
    p = [0] * (bs * nbox)
    for j in range(nbox):
        for i in range(bs):
            p[bs * j + i] = bs * ((j + i) % nbox) + i
    return p


SBOX = gen_sbox()
PBOX = gen_pbox()


class SPN:
    sbox = SBOX   # 类级标记,供加载器发现
    pbox = PBOX

    def __init__(self, sbox, pbox, key, rounds=5):
        self.SBOX, self.PBOX = sbox, pbox
        self.rounds = rounds
        self.round_keys = [key]
        k = key
        m = (1 << BLOCK) - 1
        for _ in range(rounds):
            w = ((k << ROT) | (k >> (BLOCK - ROT))) & m
            v = 0
            for i in range(NBOX):
                v |= sbox[(w >> (BS * i)) & ((1 << BS) - 1)] << (BS * i)
            k = v
            self.round_keys.append(k)

    def sub(self, x):
        s = 0
        for i in range(NBOX):
            s |= self.SBOX[(x >> (BS * i)) & ((1 << BS) - 1)] << (BS * i)
        return s

    def perm(self, x):
        y = 0
        for j in range(NBOX):
            for i in range(BS):
                if (x >> (BS * j + i)) & 1:
                    y |= 1 << self.PBOX[BS * j + i]
        return y

    def encrypt(self, pt):
        x = pt ^ self.round_keys[0]
        for rk in self.round_keys[1:self.rounds]:
            x = self.sub(x)
            x = self.perm(x)
            x ^= rk
        x = self.sub(x)
        return x ^ self.round_keys[-1]


if __name__ == "__main__":
    import hashlib
    k = int.from_bytes(hashlib.sha256(b"selftest-key").digest()[:12], "big")
    print("ct(0) =", hex(SPN(SBOX, PBOX, k).encrypt(0)))
'''


def synthetic_chall(dirpath, seed=1234, bs=6, nbox=16, rot=7):
    """写一个合成 SPN chall.py 到 dirpath,返回路径。"""
    import os
    src = (_SYN_TEMPLATE
           .replace("@BS@", str(bs)).replace("@NBOX@", str(nbox))
           .replace("@ROT@", str(rot)).replace("@SEED@", str(seed)))
    path = os.path.join(dirpath, "synth_chall.py")
    with open(path, "w") as f:
        f.write(src)
    return path
