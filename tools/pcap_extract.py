#!/usr/bin/env python3
"""pcap_extract —— pcap/pcapng 取证流提取(两度手写解析器的教训工具化)

能力:
  1) pcapng(EPB)与经典 pcap(us/ns magic)通吃;Ethernet/VLAN/IPv4/TCP;
  2) 逐连接提取 HTTP 请求(方法/路径/体),按 IP total length 裁剪 +
     同 (src,sport,dst,dport,seq) 去重(重传/重复包免疫);
  3) --field X:按文件序抽各请求 JSON 体字段 X → 拼接 hex 流;
  4) --xor-key K:hex 流 XOR 解码直出明文(逐字节外传场景);
  5) 验序(自动):请求序列 TCP TSval 单调性——非递减 ⇒ 文件序=真实时间序;
     不单调 ⇒ 大字告警,按锚点表(TSval>IP-ID>源端口)重排后再解。

纪律(quirks.md 已同步):
  - 排序必须显式 key=lambda;元组默认排序在并列时按后续元素重排
    (症状:解密全乱码但逐条记录都对);
  - 解密前先验流序,别信显示顺序。

用法:
  pcap_extract.py <file>                                # 列出 HTTP 请求(文件序)
  pcap_extract.py <file> --field data --xor-key 's3k@1'
  pcap_extract.py --selftest
"""
import argparse
import json
import struct
import sys


# ---------------- pcap / pcapng 迭代 ----------------
def iter_packets(raw):
    """yield (ts, pkt_bytes);pcapng EPB 与经典 pcap 通吃。"""
    if raw[:4] == b'\x0a\x0d\x0d\x0a':                      # pcapng SHB magic
        off = 0
        while off + 12 <= len(raw):
            btype, blen = struct.unpack('<II', raw[off:off + 8])
            if blen < 12 or off + blen > len(raw):
                break
            if btype == 6:                                   # Enhanced Packet Block
                ts_hi, ts_lo, caplen = struct.unpack('<III', raw[off + 12:off + 24])
                yield (ts_hi << 32) | ts_lo, raw[off + 28:off + 28 + caplen]
            off += blen
        return
    magic = raw[:4]
    if magic == b'\xd4\xc3\xb2\xa1':
        endian, scale = '<', 1e6
    elif magic == b'\x4d\x3c\xb2\xa1':
        endian, scale = '<', 1e9
    elif magic == b'\xa1\xb2\xc3\xd4':
        endian, scale = '>', 1e6
    elif magic == b'\xa1\xb2\x3c\x4d':
        endian, scale = '>', 1e9
    else:
        sys.exit(f'[!] unknown magic: {raw[:4].hex()}')
    off = 24                                                 # 经典 pcap 全局头
    while off + 16 <= len(raw):
        ts_s, ts_u, incl, _orig = struct.unpack(endian + 'IIII', raw[off:off + 16])
        yield ts_s + ts_u / scale, raw[off + 16:off + 16 + incl]
        off += 16 + incl


# ---------------- 链路/IP/TCP 解析 ----------------
def parse_tcp(pkt):
    if len(pkt) < 14:
        return None
    et = struct.unpack('>H', pkt[12:14])[0]
    l3 = 14
    while et == 0x8100 and len(pkt) >= l3 + 4:               # VLAN 剥层
        et = struct.unpack('>H', pkt[l3 + 2:l3 + 4])[0]
        l3 += 4
    if et != 0x0800 or len(pkt) < l3 + 20:
        return None
    ip = pkt[l3:]
    if (ip[0] >> 4) != 4 or ip[9] != 6:                      # IPv4 + TCP
        return None
    ihl = (ip[0] & 0xf) * 4
    total = struct.unpack('>H', ip[2:4])[0]
    end = min(l3 + total, len(pkt))                          # IP total length 裁剪
    src = '.'.join(map(str, ip[12:16]))
    dst = '.'.join(map(str, ip[16:20]))
    ipid = struct.unpack('>H', ip[4:6])[0]
    tcp = ip[ihl:]
    if len(tcp) < 20:
        return None
    sport, dport, seq = struct.unpack('>HHI', tcp[:8])
    doff = (tcp[12] >> 4) * 4
    tsval = None
    i = 20                                                   # TCP 选项:找 TSval(kind 8)
    while i + 1 < min(doff, len(tcp)):
        k = tcp[i]
        if k == 0:
            break
        if k == 1:
            i += 1
            continue
        ln = tcp[i + 1]
        if k == 8 and ln == 10 and i + 10 <= len(tcp):
            tsval = struct.unpack('>I', tcp[i + 2:i + 6])[0]
        i += ln
    p2 = end - l3 - ihl
    payload = tcp[doff:p2] if p2 > doff else b''
    return dict(src=src, dst=dst, ipid=ipid, sport=sport, dport=dport,
                seq=seq, tsval=tsval, payload=payload)


_METHODS = (b'GET', b'POST', b'PUT', b'HEAD', b'DELET', b'OPTIO',
            b'PATC', b'TRACE', b'CONNE')


def extract_requests(raw):
    """文件序返回 HTTP 请求(重传按 (flow,seq) 去重)。"""
    reqs, seen = [], set()
    for idx, (ts, pkt) in enumerate(iter_packets(raw)):
        t = parse_tcp(pkt)
        if not t or len(t['payload']) < 8:
            continue
        if not any(t['payload'].startswith(m) for m in _METHODS):
            continue
        key = (t['src'], t['sport'], t['dst'], t['dport'], t['seq'])
        if key in seen:
            continue
        seen.add(key)
        head, _, body = t['payload'].partition(b'\r\n\r\n')
        parts = head.split(b'\r\n')[0].split(b' ')
        r = dict(idx=idx, ts=ts)
        r.update({k: t[k] for k in ('src', 'dst', 'ipid', 'sport',
                                    'dport', 'seq', 'tsval')})
        r['method'] = parts[0].decode('latin1')
        r['path'] = parts[1].decode('latin1') if len(parts) > 1 else ''
        r['body'] = body
        reqs.append(r)
    return reqs


def verify_order(reqs):
    """TCP TSval 单调性 → (是否单调, 锚点序列)。"""
    tv = [r['tsval'] for r in reqs if r['tsval'] is not None]
    if not tv:
        return None, tv
    return all(tv[i] <= tv[i + 1] for i in range(len(tv) - 1)), tv


# ---------------- 主流程 ----------------
def run(path, field=None, xor_key=None):
    raw = open(path, 'rb').read()
    reqs = extract_requests(raw)
    if not reqs:
        print('[!] no HTTP requests found')
        return 1
    mono, tv = verify_order(reqs)
    verdict = ('OK: TSval monotone -> file order is chronological'
               if mono else 'SHUFFLED: sort by anchor (tsval>ipid>sport) BEFORE decrypting!')
    print(f'[{len(reqs)} requests] order check: {verdict}')
    for r in reqs:
        line = (f"#{r['idx']:6} {r['src']}:{r['sport']} -> {r['dst']}:{r['dport']} "
                f"{r['method']} {r['path']} body={len(r['body'])}B "
                f"tsval={r['tsval']} ipid={r['ipid']}")
        if field:
            try:
                line += f" {field}={json.loads(r['body'])[field]!r}"
            except Exception:
                line += ' <no-json-field>'
        print(line)
    if field:
        vals = []
        for r in reqs:
            try:
                vals.append(json.loads(r['body'])[field])
            except Exception:
                pass
        hexstr = ''.join(vals)
        print(f'\nfield stream ({len(vals)} vals / {len(hexstr)} hex chars): {hexstr}')
        if xor_key:
            ct = bytes.fromhex(hexstr)
            key = xor_key.encode()
            pt = bytes(c ^ key[i % len(key)] for i, c in enumerate(ct))
            print('xor decode:', pt)
    if mono is False:                                        # 乱序时给锚点表
        print('\n[anchor table] idx tsval ipid sport')
        for r in reqs:
            print(f"  #{r['idx']:6} {r['tsval']} {r['ipid']} {r['sport']}")
    return 0


# ---------------- selftest:合成 pcapng + 经典 pcap ----------------
def _mk_tcp_pkt(ipid, sport, seq, tsval, payload, flags=0x18):
    opts = b'\x01\x01\x08\x0a' + struct.pack('>II', tsval if tsval is not None else 0, 0)
    doff = (20 + len(opts)) // 4
    tcp = struct.pack('>HHIIBBHHH', sport, 80, seq, 0, doff << 4, flags,
                      8192, 0, 0) + opts + payload
    ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), ipid, 0x4000,
                     64, 6, 0, bytes([10, 0, 0, 1]), bytes([35, 196, 65, 151]))
    return bytes(12) + struct.pack('>H', 0x0800) + ip + tcp


def _mk_epb(ts, pkt):
    body = struct.pack('<IIIII', 0, ts >> 32, ts & 0xFFFFFFFF, len(pkt), len(pkt)) + pkt
    pad = (-len(body)) % 4
    blen = 8 + len(body) + pad + 4
    return struct.pack('<II', 6, blen) + body + b'\x00' * pad + struct.pack('<I', blen)


def selftest():
    def post(dat):
        return b'POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\r\n' \
               b'{"data":"' + dat.encode() + b'"}'

    shb = struct.pack('<IIIHHQI', 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0,
                      0xFFFFFFFFFFFFFFFF, 28)
    idb = struct.pack('<IIHHII', 1, 20, 1, 0, 65535, 20)
    # 3 个真请求(TSval 递增)+ 1 个重传(同 sport+seq,应被去重)
    pkts = [
        _mk_epb(1, _mk_tcp_pkt(1, 40000, 100, 1000, post('0a'))),
        _mk_epb(2, _mk_tcp_pkt(1, 40000, 100, 1050, post('0a'))),   # 重传
        _mk_epb(3, _mk_tcp_pkt(2, 40002, 200, 1100, post('09'))),
        _mk_epb(4, _mk_tcp_pkt(3, 40004, 300, 1200, post('08'))),
    ]
    raw = shb + idb + b''.join(pkts)
    reqs = extract_requests(raw)
    assert len(reqs) == 3, f'expect 3 reqs after dedup, got {len(reqs)}'
    vals = [json.loads(r['body'])['data'] for r in reqs]
    assert vals == ['0a', '09', '08'], vals
    mono, _ = verify_order(reqs)
    assert mono is True, 'TSval should be monotone in file order'
    ct = bytes.fromhex(''.join(vals))
    key = b'K'
    assert bytes(c ^ key[i % len(key)] for i, c in enumerate(ct)) == b'ABC'

    # 经典 pcap 分支
    gh = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    p1 = _mk_tcp_pkt(9, 41000, 500, None, post('ff'))
    p2 = _mk_tcp_pkt(10, 41002, 600, None, post('00'))
    recs = b''
    for i, p in enumerate((p1, p2)):
        recs += struct.pack('<IIII', 1700000000, i, len(p), len(p)) + p
    reqs2 = extract_requests(gh + recs)
    assert len(reqs2) == 2, len(reqs2)
    assert [json.loads(r['body'])['data'] for r in reqs2] == ['ff', '00']

    print('[selftest] pcap_extract: dedup/order/xor/classic-pcap all PASS')
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('file', nargs='?')
    ap.add_argument('--field', help='按文件序抽取各请求 JSON 体字段,拼 hex 流')
    ap.add_argument('--xor-key', help='hex 流 XOR 解码(循环 key)')
    ap.add_argument('--selftest', action='store_true')
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.file:
        ap.error('need <file> or --selftest')
    return run(a.file, a.field, a.xor_key)


if __name__ == '__main__':
    sys.exit(main())
