"""MALVORA lab — static sweep for packing / encryption / anti-analysis over every sample.

Writes intel/packer_sweep_<date>.json and prints a table. Heuristics (each sample gets a list of flags):
  packer_lib        native library of a known Android protector/packer
  stub_dex          tiny classes.dex (< 60 KB) next to a native lib or a big encrypted asset -> payload is elsewhere
  encrypted_asset   assets/raw file > 20 KB with Shannon entropy > 7.6 and no known magic
  dex_in_asset      assets/raw file that is a DEX/APK/ZIP (plain, or XOR'd with a single byte)
  string_enc        dex with very few readable URL/API strings but many Base64 / short random strings + Cipher/Base64 usage
  dynamic_loading   DexClassLoader / InMemoryDexClassLoader / System.load in dex strings
  anti_analysis     root/emulator/debugger/hooking check strings in dex
  reflection_heavy  many Class.forName / getDeclaredMethod strings
  multidex_apk      secondary APK/DEX embedded (dropper)
"""
import json, zipfile, re, math, glob, os, sys, datetime, collections, hashlib
LAB = os.environ.get("LAB", os.path.expanduser("~/mnt/apk-lab"))
PACKER = re.compile(r"libjiagu|libDexHelper|libshell|libAPKProtect|libyximg|libsecexe|libnesec|libprotectClass|libbaiduprotect|libtup\.so|libmobisec|libdexprotector|libcms\.so|libstub|libjni_encrypt|libdexjni|libpairip|libdexhelper|libtosprotection|libsgmain|libcovault|libapp_protect|liblegu|libnqshield|libkwscmm|libijm|libexec\.so|libAppGuard|libalicomphonenumberauthsdk|libdexload|libvdog|libjni_sdk|libfdog|libnativelib|libd3|libnms", re.I)
ANTI = re.compile(rb"/system/xbin/su|/sbin/su|/system/bin/su|magisk|Superuser|supersu|RootBeer|isRooted|test-keys|goldfish|ranchu|generic_x86|genymotion|vbox86|ro\.kernel\.qemu|isEmulator|isDebuggerConnected|TracerPid|frida|xposed|XposedBridge|adb_enabled|development_settings_enabled|/proc/self/maps|getInstallerPackageName|isFromMockProvider", re.I)
DYN = re.compile(rb"dalvik/system/DexClassLoader|InMemoryDexClassLoader|dalvik/system/DexFile|System;->load|loadLibrary|PathClassLoader", re.I)
CRYPTO = re.compile(rb"javax/crypto/Cipher|AES/CBC|AES/ECB|DESede|Blowfish|RC4|PBEWithMD5|SecretKeySpec|android/util/Base64|Ljava/util/Base64", re.I)
REFL = re.compile(rb"Ljava/lang/Class;->forName|getDeclaredMethod|getDeclaredField|setAccessible", re.I)
MAGIC = {b"dex\n": "dex", b"PK\x03\x04": "zip/apk", b"\x89PNG": "png", b"\xff\xd8\xff": "jpg", b"GIF8": "gif", b"RIFF": "riff", b"OggS": "ogg", b"\x1f\x8b": "gzip", b"ftyp": "mp4", b"<?xm": "xml", b"{": "json", b"[": "json", b"\x00\x00\x01\x00": "ico", b"wOFF": "woff", b"OTTO": "otf", b"\x00\x01\x00\x00": "ttf", b"BM": "bmp", b"WEBP": "webp", b"\x7fELF": "elf"}
def zread(z, n):
    """read a member even when its 'encrypted' flag bit is set (Android ignores it; analysts' tools choke on it)"""
    zi = z.getinfo(n)
    try: return z.read(zi)
    except RuntimeError:
        zi.flag_bits &= ~0x1
        try: return z.read(zi)
        except Exception: return b""
    except zipfile.BadZipFile as e:      # overlapping entries / bogus sizes (SignatureKiller, zip-bomb look-alikes): read the raw stream ourselves
        try:
            import zlib
            f = z.fp; f.seek(zi.header_offset); hdr = f.read(30)
            nlen = int.from_bytes(hdr[26:28], "little"); elen = int.from_bytes(hdr[28:30], "little")
            f.seek(zi.header_offset + 30 + nlen + elen); raw = f.read(zi.compress_size)
            return raw if zi.compress_type == 0 else zlib.decompress(raw, -15)
        except Exception: return b""
def entropy(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())
def magic_of(b):
    for k, v in MAGIC.items():
        if b.startswith(k) or (k == b"ftyp" and b[4:8] == k) or (k == b"WEBP" and b[8:12] == k): return v
    return None
def xor_dex(b):
    # single-byte XOR'd dex/zip?
    for k in (b[0] ^ 0x64, b[0] ^ 0x50):
        if k == 0: continue
        h = bytes(x ^ k for x in b[:8])
        if h.startswith(b"dex\n") or h.startswith(b"PK\x03\x04"): return k
    return None
rows = []
for apk in sorted(glob.glob(f"{LAB}/samples/*.apk")):
    sha = os.path.basename(apk)[:64]; flags = []; notes = {}
    try: z = zipfile.ZipFile(apk)
    except Exception as e: rows.append({"sha256": sha, "flags": ["not_zip"], "notes": {"err": str(e)[:80]}}); continue
    names = z.namelist()
    infos = sorted(z.infolist(), key=lambda i: i.header_offset); end = -1; ov = []
    for i in infos:
        if i.header_offset < end: ov.append(i.filename)
        end = i.header_offset + 30 + len(i.filename.encode("utf-8", "ignore")) + len(i.extra) + i.compress_size
    if ov: flags.append("zip_overlap_trick"); notes["zip_overlap_trick"] = ov[:5]
    if any("signaturekiller" in n.lower() or "origin.apk" in n.lower() for n in names): flags.append("signature_killer")
    libs = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
    pl = sorted({os.path.basename(n) for n in libs if PACKER.search(os.path.basename(n))})
    if pl: flags.append("packer_lib"); notes["packer_lib"] = pl
    dexes = [n for n in names if re.fullmatch(r"classes\d*\.dex", n)]
    dsz = {n: z.getinfo(n).file_size for n in dexes}
    enc_flag = [n for n in names if z.getinfo(n).flag_bits & 0x1]
    if enc_flag: flags.append("zip_flag_trick"); notes["zip_flag_trick"] = enc_flag[:5]
    blob = b"".join(zread(z, n) for n in dexes[:12]) if dexes else b""
    ea = []; da = []
    for n in names:
        if not (n.startswith("assets/") or n.startswith("res/raw/") or n.startswith("lib/")) or n.endswith("/"): continue
        sz = z.getinfo(n).file_size
        if sz < 20480: continue
        b = zread(z, n)
        if not b: continue
        m = magic_of(b[:16])
        if n.startswith("lib/") and m == "elf": continue
        if m in ("dex", "zip/apk"): da.append({"file": n, "size": sz, "type": m}); continue
        k = xor_dex(b)
        if k: da.append({"file": n, "size": sz, "type": f"xor{k:02x}"}); continue
        if m is None:
            e = entropy(b[:262144])
            if e > 7.6: ea.append({"file": n, "size": sz, "entropy": round(e, 2)})
    if da: flags.append("dex_in_asset"); notes["dex_in_asset"] = da[:6]
    if ea: flags.append("encrypted_asset"); notes["encrypted_asset"] = ea[:6]
    if dexes and sum(dsz.values()) < 61440 and (libs or ea or da): flags.append("stub_dex"); notes["dex_total"] = sum(dsz.values())
    urls = len(re.findall(rb"https?://[a-z0-9]", blob)); strs = len(re.findall(rb"[\x20-\x7e]{6,}", blob))
    b64 = len(re.findall(rb"[A-Za-z0-9+/]{24,}={0,2}", blob))
    if blob and CRYPTO.search(blob) and urls == 0 and b64 > 40: flags.append("string_enc"); notes["b64_blobs"] = b64
    if blob and DYN.search(blob): flags.append("dynamic_loading"); notes["dynamic_loading"] = sorted({m.decode("latin-1") for m in DYN.findall(blob)})[:6]
    an = sorted({m.decode("latin-1").lower() for m in ANTI.findall(blob)})
    if an: flags.append("anti_analysis"); notes["anti_analysis"] = an[:12]
    if len(REFL.findall(blob)) > 300: flags.append("reflection_heavy")
    inner = [n for n in names if n.lower().endswith((".apk", ".dex", ".jar")) and not re.fullmatch(r"classes\d*\.dex", n)]
    if inner: flags.append("multidex_apk"); notes["inner"] = inner[:6]
    rows.append({"sha256": sha, "flags": flags, "notes": notes, "dex_total": sum(dsz.values()), "libs": len(libs)})
    print(sha[:12], flags, flush=True)
out = f"{LAB}/intel/packer_sweep_{datetime.date.today().isoformat()}.json"
json.dump(rows, open(out, "w"), indent=1, ensure_ascii=False)
c = collections.Counter(f for r in rows for f in r["flags"]); print(len(rows), dict(c))
for r in rows:
    if any(f in r["flags"] for f in ("packer_lib", "stub_dex", "encrypted_asset", "dex_in_asset", "string_enc")): print(r["sha256"][:12], r["flags"], json.dumps(r["notes"], ensure_ascii=False)[:160])
