#!/usr/bin/env python3
"""Decrypt Velora's encrypted config assets (dd.txt = base C2 domain, ddv.txt = domain used when a VPN is active,
data.txt = extra config) in every sample, using the AES-CTR key recovered from the payload's key-obfuscation chain
(com.velora.cloud.d41 → base64 'kRMP8bRR...' → key=dec[8:40], nonce=dec[40:48]+8×0x00). Output: intel/velora_assets_<date>.json"""
import zipfile, base64, glob, json, os, sys, datetime, re
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
KEY=bytes.fromhex('5160766a1e9a59ec42be90d9c9f7aa7bca7245abb3d3716e9b0178acef6dd2ef'); NONCE=bytes.fromhex('93b3a259ea954395')+b'\0'*8
def zread(z, n):
    zi = z.getinfo(n)
    try: return z.read(zi)
    except RuntimeError:
        zi.flag_bits &= ~0x1
        try: return z.read(zi)
        except Exception: pass
    except Exception: pass
    import zlib
    f = z.fp; f.seek(zi.header_offset); hdr = f.read(30)
    nlen = int.from_bytes(hdr[26:28], "little"); elen = int.from_bytes(hdr[28:30], "little")
    f.seek(zi.header_offset + 30 + nlen + elen); raw = f.read(zi.compress_size)
    return raw if zi.compress_type == 0 else zlib.decompress(raw, -15)
def dec(b):
    try: raw=base64.b64decode(b.strip())
    except Exception: raw=b
    c=Cipher(algorithms.AES(KEY),modes.CTR(NONCE)).decryptor(); return c.update(raw)+c.finalize()
LAB=os.environ.get('LAB','.'); out={}
for apk in sorted(glob.glob(f'{LAB}/samples/*.apk')):
    sha=os.path.basename(apk)[:64]
    try: z=zipfile.ZipFile(apk)
    except Exception as e: continue
    names=set(z.namelist()); hit={}
    for n in ('assets/dd.txt','assets/ddv.txt','assets/data.txt'):
        if n in names:
            try:
                b=zread(z,n)
            except Exception as e:
                hit[n]={'error':str(e)}; continue
            p=dec(b)
            txt=p.decode('utf-8','replace')
            ok=bool(re.fullmatch(r'[\x20-\x7e\s]{1,400}',txt))
            hit[n]={'plain':txt if ok else None,'hex':p[:48].hex() if not ok else None,'enc_len':len(b),'raw_head':b[:40].decode('latin1')}
    if hit: out[sha]=hit
json.dump(out,open(f'{LAB}/intel/velora_assets_{datetime.date.today().isoformat()}.json','w'),indent=1,ensure_ascii=False)
for sha,h in out.items():
    print(sha[:8], {k.split('/')[-1]:(v.get('plain') or ('?'+str(v.get('hex'))[:20])) for k,v in h.items()})
print(len(out),'samples with velora assets')
