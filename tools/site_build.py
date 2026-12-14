#!/usr/bin/env python3
"""MALVORA public site generator — builds a static, RTL, mobile-first, SEO-complete site from the lab's own data.

  python tools/site_build.py            -> writes ./site/  (index.html, networks/, iocs/, reports/, about/, data/stats.json, sitemap.xml, robots.txt, ...)

Publishes ONLY public-safe material: aggregate counts, malware family descriptions, attacker infrastructure (domains/IPs/hashes
= standard IOC sharing), takedown progress. Never: victim data, card numbers, attacker tokens/keys, private Telegram invites,
operator phone numbers, bot report screenshots.
"""
import json, glob, os, re, collections, datetime, html, shutil, hashlib
LAB = os.environ.get("LAB", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(LAB, "site"); SITE = "https://malvora.webamooz.com"
TODAY = datetime.date.today(); NOW = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
LEGIT = {"eligoldgallery.com", "digipostal.ir", "baambank.ir", "adliran.ir", "charisma.ir"}

def jload(p, d=None):
    try: return json.load(open(os.path.join(LAB, p), encoding="utf-8"))
    except Exception: return d
def fa(n):
    return f"{n:,}".translate(str.maketrans("0123456789,", "۰۱۲۳۴۵۶۷۸۹٬"))
def jalali(d):
    """Gregorian date -> Jalali (algorithm of jdf / Kazimierz Borkowski), returns (y,m,d)."""
    gy, gm, gd = d.year, d.month, d.day
    g_d_m = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
    jy = 979 if gy > 1600 else 0
    gy2 = gy - 1600 if gy > 1600 else gy - 621
    gy3 = gy2 + 1 if gm > 2 else gy2
    days = 365 * gy2 + (gy3 + 3) // 4 - (gy3 + 99) // 100 + (gy3 + 399) // 400 - 80 + gd + g_d_m[gm - 1]
    jy += 33 * (days // 12053); days %= 12053
    jy += 4 * (days // 1461); days %= 1461
    if days > 365: jy += (days - 1) // 365; days = (days - 1) % 365
    jm = 1 + days // 31 if days < 186 else 7 + (days - 186) // 30
    jd = 1 + (days % 31 if days < 186 else (days - 186) % 30)
    return jy, jm, jd
JM = ["", "فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور", "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند"]
def jdate(d):
    y, m, dd = jalali(d); return f"{fa(dd)} {JM[m]} {fa(y)}"

# ------------------------------------------------------------------ data
statics = []
for p in glob.glob(f"{LAB}/cases/*/static.json"):
    try: statics.append(json.load(open(p, encoding="utf-8")))
    except Exception: pass
infra = jload("intel/infra.json", {}); infra = infra["items"] if isinstance(infra, dict) else infra
takedown = jload("reports/takedown_status.json", {"items": []})["items"]
_ht = sorted(glob.glob(f"{LAB}/intel/httpcheck_*_table.json")); httpt = json.load(open(_ht[-1], encoding="utf-8")) if _ht else {}
LIVE = (jload("intel/liveness.json", {}) or {}).get("hosts", {})
import importlib.util as _ilu; _sp = _ilu.spec_from_file_location("liveness", f"{LAB}/tools/liveness.py"); _lv = _ilu.module_from_spec(_sp); _sp.loader.exec_module(_lv)
wallets = jload("wallets/watchlist.json", {"wallets": []})["wallets"]
watch = jload("telegram/watchlist.json", {"targets": [], "candidates": []})
fbk = jload("intel/firebase_keys.json", {})
sweep = jload(f"intel/packer_sweep_{TODAY.isoformat()}.json") or (sorted(glob.glob(f"{LAB}/intel/packer_sweep_*.json")) and json.load(open(sorted(glob.glob(f"{LAB}/intel/packer_sweep_*.json"))[-1]))) or []
audit = sorted(glob.glob(f"{LAB}/intel/audit_c2_*.json")); audit = json.load(open(audit[-1])) if audit else []
timeline = jload("reports/bank/activity_timeline.json", {"months": {}})
# telegram monitoring (aggregate only, no handles)
tg_day = collections.Counter(); tg_hist_chans = 0; tg_posts = 0
for p in glob.glob(f"{LAB}/telegram/history/*.json"):
    try: posts = (json.load(open(p, encoding="utf-8")).get("posts") or [])
    except Exception: continue
    if posts: tg_hist_chans += 1
    for m in posts:
        d = (m.get("date") or "")[:10]
        if d and d >= (TODAY - datetime.timedelta(days=60)).isoformat(): tg_day[d] += 1; tg_posts += 1
tg_types = collections.Counter((x.get("type") or "other") for x in watch.get("targets", []))
tg_series = [(d, tg_day.get(d, 0)) for d in ((TODAY - datetime.timedelta(days=i)).isoformat() for i in range(59, -1, -1))]

FAMILY_MAP = [  # (regex on static family, public name)
    (r"velora|vision", "Velora / Vision"), (r"catx", "CatX"), (r"lebeka", "Lebeka"), (r"spider", "Spider"), (r"xnotice|netix", "xnotice / Netix"),
    (r"mad rat|basdoor|madremote", "Mad RAT / BasDoor"), (r"realrat", "RealRAT"), (r"funytun", "funytun"), (r"zirex|dolatyar", "Zirex / Dolatyar"),
    (r"devixor", "devixor"), (r"sms-phishing farm|sms farm|pardakht", "مزرعهٔ پیامکی"), (r"limofilm|adware|out of scope", "خارج از دامنه (adware)"),
]
def pub_family(f):
    f = (f or "").lower()
    for rx, name in FAMILY_MAP:
        if re.search(rx, f): return name
    if f.startswith("packed"): return "packed (در حال تحلیل)"
    if f in ("", "unknown", "unrelated"): return "ناشناخته"
    return f[:24]
def audit_family(x):
    f = x.get("family") or "unknown"; v = x.get("verdict") or ""
    if not f.startswith(("unknown", "packed")): return pub_family(f)
    if v == "unrelated-or-unknown": return "بی‌خطر / نامرتبط"
    return "مشکوک (خانوادهٔ نامشخص)"
fam_counts = collections.Counter(audit_family(x) for x in audit) if audit else collections.Counter(pub_family(s.get("family")) for s in statics)
# risky vs benign from audit
risky = sum(1 for a in audit if a.get("sms") or a.get("acc") or a.get("ovl") or a.get("packed") or a.get("verdict") in ("suspicious", "known-family"))
risky_c2 = sum(1 for a in audit if (a.get("sms") or a.get("acc") or a.get("ovl") or a.get("packed") or a.get("verdict") in ("suspicious", "known-family")) and (a.get("shosts") or a.get("dhosts") or a.get("tg") or a.get("fb")))
# samples per day
per_day = collections.Counter((s.get("analysed") or "")[:10] for s in statics if s.get("analysed"))
days_sorted = sorted(d for d in per_day if d)
cum = []; c = 0
for d in days_sorted: c += per_day[d]; cum.append((d, per_day[d], c))
# infra
kind_c = collections.Counter((i.get("kind") or "other").split("_")[0] for i in infra)
inf_fam = collections.Counter(pub_family(i.get("family")) for i in infra)
# takedown
def td_state(i):
    ln = i.get("live_now")
    if ln in ("SUSPENDED", "DEAD", "DOWN"): return "down"
    if ln in ("UP", "FILTERED"): return "live"
    st = (i.get("status") or "").lower()
    if any(k in st for k in ("down", "hold", "suspend", "removed", "terminated", "dead", "no dns", "nxdomain", "closed")) and "reported — live" not in st: return "down"
    return "live"
td_down = sum(1 for i in takedown if td_state(i) == "down"); td_live = len(takedown) - td_down
recip = collections.Counter()
for i in takedown:
    for r in re.split(r"[,;+/]| and ", i.get("reported_to") or ""):
        r = r.strip().lower()
        for k, name in [("cloudflare", "Cloudflare"), ("dynadot", "Dynadot"), ("namecheap", "Namecheap"), ("arvan", "ArvanCloud"), ("joker", "Joker"), ("hostinger", "Hostinger"), ("hetzner", "Hetzner"), ("atak|apiname", "Atak"), ("hostsailor|host sailor", "Host Sailor"), ("hostiran", "HostIran"), ("parspack", "ParsPack"), ("github", "GitHub"), ("digitalocean", "DigitalOcean"), ("leaseweb", "Leaseweb"), ("google|firebase", "Google"), ("nicnames", "NicNames"), ("mizban", "MizbanCloud"), ("ovh", "OVH"), ("tencent", "Tencent"), ("afraid|freedns", "FreeDNS"), ("publicdomainregistry|pdr", "PDR"), ("namesilo", "NameSilo")]:
            if re.search(k, r): recip[name] += 1; break
# live host check
_SKIP_HC = {"api.cloudflare.com", "api.telegram.org", "lpa.ds.gsma.com", "z-p42.graph.instagram.com", "p-audates-delivery.24-7.ro", "psyhozvpn.24-7.ro", "android.limofilmapp.com", "hibody.sbs", "googfilmazappfordownfilmmedis.xyz", "api.hivepanel.site", "apksam.com", "watsbplus.com", "xsup.xyz"}
hc = collections.Counter(v["state"] for h, v in LIVE.items() if v["state"] not in ("LEGIT", "UNKNOWN", "EXCLUDED")) if LIVE else (collections.Counter(re.split(r"[ (?]", v)[0] for h, v in httpt.items() if h not in _SKIP_HC) if httpt else {})
# packer stats
pk = collections.Counter(f for r in sweep for f in r.get("flags", []))
# card channel timeline (aggregate only)
months = timeline.get("months", {})
# IOC table (public): domains / IPs with family & role; exclude legit & .ir
def ioc_rows():
    rows = []
    for i in infra:
        idv = (i.get("id") or "").strip(); k = (i.get("kind") or "").lower()
        if not idv or idv.lower() in LEGIT or _lv.is_legit(idv.lower().split("/")[0]) or i.get("public") is False or idv.endswith(".ir") or "benign" in (i.get("family") or "").lower() or "out of scope" in (i.get("family") or "").lower(): continue
        if k.startswith("firebase"): typ = "Firebase"; idv = idv.replace("firebase:", "")
        elif re.match(r"^\d+\.\d+\.\d+\.\d+$", idv): typ = "IP"
        elif k in ("domain", "host", "c2", "lure", "c2-aux", "offmode-sms", "customer") or "." in idv: typ = "دامنه"
        else: continue
        live = (LIVE.get(idv.lower()) or {}).get("state", "")
        rows.append({"ioc": idv, "type": typ, "family": pub_family(i.get("family")), "role": re.sub(r"\s*\([0-9a-f]{8,}\)", "", (i.get("role") or "")).strip()[:70], "status": {"UP": "زنده", "DOWN": "خاموش", "DEAD": "خاموش", "ORIGIN_DOWN": "خاموش", "CONTENT_REMOVED": "خاموش", "PARKED": "خاموش", "SUSPENDED": "مسدود", "FILTERED": "فیلتر"}.get(live, "—")})
    return sorted(rows, key=lambda r: (r["family"], r["type"], r["ioc"]))
iocs = ioc_rows()
hashes = sorted({(s["sha256"], pub_family(s.get("family")), (s.get("label") or "")[:30]) for s in statics if s.get("sha256") and pub_family(s.get("family")) not in ("ناشناخته", "خارج از دامنه (adware)")})
stats = {
    "generated": NOW, "samples": len(statics), "risky": risky, "risky_with_c2": risky_c2, "families": fam_counts.most_common(), "per_day": cum,
    "infra_total": len(infra), "infra_kinds": kind_c.most_common(), "infra_families": inf_fam.most_common(),
    "takedown_total": len(takedown), "takedown_down": td_down, "takedown_live": td_live, "reports_by_recipient": recip.most_common(),
    "hostcheck": dict(hc), "wallets": len(wallets), "watch_targets": len(watch.get("targets", [])), "watch_candidates": len(watch.get("candidates", [])),
    "firebase_projects": len(fbk), "secrets_quarantined": 0  # (internal counter removed in public copy),
    "packers": pk.most_common(), "tg_per_day": tg_series, "tg_types": dict(tg_types), "tg_channels_groups": tg_types.get("channel", 0) + tg_types.get("group", 0), "tg_bots": tg_types.get("bot", 0), "tg_history_channels": tg_hist_chans, "tg_posts_60d": tg_posts, "card_channel_months": months, "iocs": len(iocs), "hashes": len(hashes),
}

# ------------------------------------------------------------------ html
CSS = r"""
:root{--bg:#0e1320;--bg2:#161d2e;--panel:#1c2538;--line:#2a3650;--ink:#f4f1ea;--body:#c5cddc;--muted:#8a97b0;--orange:#f5a623;--cyan:#4cc9f0;--green:#5bd39a;--red:#f26d6d;--brand:#3fc79b;--web:#0088ff}
@media (prefers-color-scheme: light){:root{--bg:#f6f5f1;--bg2:#ffffff;--panel:#ffffff;--line:#dedbd2;--ink:#121a26;--body:#3a4454;--muted:#5a6372;--orange:#b86b00;--cyan:#0b6f91;--green:#1d7a4a;--red:#b42318;--brand:#0f5e4a}}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font-family:Vazirmatn,Tahoma,sans-serif;line-height:1.75;font-size:17px}
a{color:var(--cyan);text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1140px;margin:0 auto;padding:0 20px}
header.top{position:sticky;top:0;z-index:20;background:color-mix(in srgb,var(--bg) 88%,transparent);backdrop-filter:blur(10px);border-bottom:1px solid var(--line)}
.nav{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:12px 0}
.logo{font-weight:900;font-size:22px;letter-spacing:.5px;color:var(--ink);display:inline-flex;align-items:center;gap:9px;text-decoration:none!important}.logo img{height:36px;width:auto}.logo b{font-weight:900;white-space:nowrap}.logo span{color:var(--orange)}
.nav nav{display:flex;align-items:center}.nav ul{display:flex;gap:18px;list-style:none;margin:0;padding:0;flex-wrap:wrap}.nav a{color:var(--body);font-size:15px}.nav a.active{color:var(--orange)}
.hero{padding:56px 0 24px}.hero h1{font-size:clamp(28px,5vw,46px);line-height:1.25;margin:0 0 14px;font-weight:900}
.hero p.lead{font-size:clamp(17px,2.2vw,21px);color:var(--body);max-width:780px}
.eyebrow{color:var(--orange);font-weight:700;font-size:15px;margin:0 0 8px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin:28px 0}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:18px 16px}
.kpi b{display:block;font-size:clamp(28px,4vw,40px);font-weight:900;color:var(--orange);line-height:1.1}.kpi.c b{color:var(--cyan)}.kpi.g b{color:var(--green)}
.kpi span{color:var(--muted);font-size:14px}
section{padding:36px 0;border-top:1px solid var(--line)}h2{font-size:clamp(22px,3.4vw,32px);margin:0 0 8px;font-weight:800}h3{font-size:20px;margin:0 0 6px}
.sub{color:var(--muted);margin:0 0 20px;font-size:15px}
.grid{display:grid;gap:18px}.g2{grid-template-columns:repeat(auto-fit,minmax(300px,1fr))}.g3{grid-template-columns:repeat(auto-fit,minmax(260px,1fr))}
.card{background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:22px}
.card p{color:var(--body);margin:6px 0}.tag{display:inline-block;background:var(--bg2);border:1px solid var(--line);border-radius:999px;padding:2px 12px;font-size:13px;color:var(--body);margin:2px 2px 2px 0}
.chart{background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:16px;min-height:280px;position:relative}
.chart canvas{max-height:360px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:right;vertical-align:top}th{color:var(--orange);font-weight:800;position:sticky;top:0;background:var(--panel);z-index:1}
.tablewrap{overflow:auto;border:1px solid var(--line);border-radius:14px;background:var(--panel);max-height:70vh}
code,.mono{font-family:ui-monospace,Menlo,Consolas,monospace;direction:ltr;unicode-bidi:embed;font-size:13px;word-break:break-all}
.ok{color:var(--green);font-weight:700}.bad{color:var(--red);font-weight:700}.warn{color:var(--orange);font-weight:700}
.steps{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;counter-reset:s}.step{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px;counter-increment:s}.step:before{content:counter(s);display:inline-grid;place-items:center;width:28px;height:28px;border-radius:50%;background:var(--orange);color:#1a1200;font-weight:900;margin-bottom:8px}
.cta{background:linear-gradient(135deg,var(--orange),#ffcc70);color:#1a1200;border-radius:22px;padding:34px;margin:36px 0}
.cta h2{color:#1a1200}.cta a.btn{display:inline-block;background:#1a1200;color:#fff;border-radius:12px;padding:12px 22px;font-weight:800;margin-top:10px}
footer{border-top:1px solid var(--line);padding:34px 0 50px;color:var(--muted);font-size:14px}
.brands{display:flex;gap:34px;align-items:center;flex-wrap:wrap;margin:14px 0 18px}.brand{display:inline-flex;align-items:center;gap:12px;background:var(--bg2);border:1px solid var(--line);border-radius:14px;padding:10px 16px;text-decoration:none!important}.brand img{height:46px}.brand img{height:46px;width:auto;display:block}
.brand .wa{font-weight:900;font-size:22px;color:#0088ff;line-height:1.1;display:flex;flex-direction:column}.brand .wa small{font-weight:400;font-size:11px;color:var(--muted)}
.notice{background:var(--bg2);border:1px dashed var(--line);border-radius:14px;padding:14px 18px;color:var(--body);font-size:14px}
.search{width:100%;padding:12px 14px;border-radius:12px;border:1px solid var(--line);background:var(--bg2);color:var(--ink);font:inherit;margin:0 0 12px}
.prog{height:14px;background:var(--bg2);border-radius:999px;overflow:hidden;border:1px solid var(--line)}.prog i{display:block;height:100%;background:var(--green)}
.donate{background:linear-gradient(90deg,#1a1200,#3a2a00);color:#ffe9b3;font-size:14px;padding:8px 0;text-align:center}.donate .wrap{display:flex;gap:10px;align-items:center;justify-content:center;flex-wrap:wrap}
.dbtn{display:inline-block;border-radius:999px;padding:4px 14px;font-weight:800;font-size:13px;text-decoration:none!important;color:#1a1200;background:var(--orange)}.dbtn.paypal{background:#ffcc70}.dbtn.mini{padding:3px 10px;margin-inline-start:6px}
.dfloat{position:fixed;left:50%;bottom:14px;transform:translate(-50%,120px);display:flex;align-items:center;gap:8px;background:#1a1200;color:#ffe9b3;border:1px solid #5a4200;border-radius:999px;padding:7px 10px 7px 16px;font-size:13px;box-shadow:0 10px 30px rgba(0,0,0,.35);z-index:30;transition:transform .35s ease,opacity .35s;opacity:0;white-space:nowrap;max-width:96vw}
.dfloat.show{transform:translate(-50%,0);opacity:1}.dfloat .dbtn{padding:4px 12px;font-size:12px}.dclose{background:transparent;border:0;color:#ffe9b3;font-size:18px;line-height:1;cursor:pointer;padding:0 4px}
@media (prefers-color-scheme: light){.dfloat{background:#fff7e3;color:#4a3300;border-color:#f0d9a0;box-shadow:0 10px 30px rgba(0,0,0,.15)}.dclose{color:#4a3300}}
@media(max-width:480px){.dfloat{font-size:12px;gap:6px;padding:6px 8px 6px 12px}.dfloat>span{display:none}}
@media (prefers-color-scheme: light){.donate{background:linear-gradient(90deg,#fff3d6,#ffe4a8);color:#4a3300}}
html[dir=ltr] body{font-family:Manrope,Vazirmatn,system-ui,sans-serif}html[dir=ltr] th,html[dir=ltr] td{text-align:left}
a.lang{display:inline-block;margin-inline-start:14px;border:1px solid var(--line);border-radius:999px;padding:2px 11px;font-weight:800;font-size:13px;color:var(--ink)!important;background:var(--bg2)}a.lang:hover{border-color:var(--orange);text-decoration:none}
@media(max-width:720px){.donate span{display:block;width:100%}.dbtn.mini{display:none}.nav ul{gap:12px}.nav a{font-size:13px}.hero{padding:34px 0 10px}table{font-size:13px}th,td{padding:7px 6px}}
"""
JS = r"""
(function(){
const fa=n=>String(n).replace(/\d/g,d=>'۰۱۲۳۴۵۶۷۸۹'[d]);
const EN=document.documentElement.lang==='en'; const T=EN?{cum:'cumulative',daily:'daily',samples:'samples',reports:'reports',msgs:'msgs/day',msg:'messages'}:{cum:'تجمعی',daily:'روزانه',samples:'نمونه',reports:'گزارش',msgs:'پیام/روز',msg:'پیام'};
document.querySelectorAll('a[data-setlang]').forEach(a=>a.addEventListener('click',()=>{try{localStorage.setItem('malvora_lang',a.dataset.setlang);}catch(e){}}));
fetch('/data/stats.json?v='+(document.body.dataset.v||'0')).then(r=>r.json()).then(S=>{
 if(!window.Chart) return; Chart.defaults.font.family=EN?'Manrope, system-ui, sans-serif':'Vazirmatn, Tahoma, sans-serif'; const FAMS=EN&&S.families_en?S.families_en:S.families; Chart.defaults.color=getComputedStyle(document.body).getPropertyValue('--body');
 const grid=getComputedStyle(document.body).getPropertyValue('--line');
 const mk=(id,cfg)=>{const el=document.getElementById(id); if(el) new Chart(el,cfg);};
 mk('c_cum',{type:'line',data:{labels:S.per_day.map(x=>x[0].slice(5)),datasets:[{label:T.cum,data:S.per_day.map(x=>x[2]),borderColor:'#f5a623',backgroundColor:'rgba(245,166,35,.15)',fill:true,tension:.3,pointRadius:2},{label:T.daily,data:S.per_day.map(x=>x[1]),borderColor:'#4cc9f0',backgroundColor:'#4cc9f0',type:'bar'}]},options:{plugins:{legend:{rtl:!EN}},scales:{x:{grid:{color:grid}},y:{grid:{color:grid},beginAtZero:true}}}});
 mk('c_fam',{type:'bar',data:{labels:FAMS.map(x=>x[0]),datasets:[{label:T.samples,data:FAMS.map(x=>x[1]),backgroundColor:FAMS.map(x=>(x[0].startsWith('بی‌خطر')||x[0].startsWith('Benign'))?'#8a97b0':x[0].startsWith('Velora')?'#f5a623':'#4cc9f0'),borderRadius:6}]},options:{indexAxis:'y',plugins:{legend:{display:false}},scales:{x:{grid:{color:grid},beginAtZero:true},y:{grid:{display:false}}}}});
 const rep={type:'bar',data:{labels:S.reports_by_recipient.map(x=>x[0]),datasets:[{label:T.reports,data:S.reports_by_recipient.map(x=>x[1]),backgroundColor:'#f5a623',borderRadius:6}]},options:{plugins:{legend:{display:false}},scales:{x:{grid:{display:false}},y:{grid:{color:grid},beginAtZero:true}}}};
 mk('c_rep',rep); mk('c_rep2',JSON.parse(JSON.stringify(rep)));
 mk('c_tg',{type:'bar',data:{labels:(S.tg_per_day||[]).map(x=>x[0].slice(5)),datasets:[{label:T.msgs,data:(S.tg_per_day||[]).map(x=>x[1]),backgroundColor:'#4cc9f0',borderRadius:4}]},options:{plugins:{legend:{display:false}},scales:{x:{grid:{display:false},ticks:{maxTicksLimit:12}},y:{grid:{color:grid},beginAtZero:true}}}});
 const M=Object.keys(S.card_channel_months||{}).sort(); mk('c_cards',{type:'bar',data:{labels:M,datasets:[{label:T.msg,data:M.map(m=>S.card_channel_months[m].total||0),backgroundColor:M.map(m=>(S.card_channel_months[m].total||0)>400?'#f5a623':'#4cc9f0'),borderRadius:5}]},options:{plugins:{legend:{display:false}},scales:{x:{grid:{display:false}},y:{grid:{color:grid},beginAtZero:true}}}});
}).catch(()=>{});
const df=document.getElementById('dfloat'); if(df){let closed=false; try{closed=sessionStorage.getItem('dfloat')==='1';}catch(e){}
 const upd=()=>{const on=!closed&&window.scrollY>260; df.classList.toggle('show',on); df.setAttribute('aria-hidden',on?'false':'true');};
 window.addEventListener('scroll',upd,{passive:true}); upd();
 const dc=document.getElementById('dclose'); if(dc) dc.addEventListener('click',()=>{closed=true; try{sessionStorage.setItem('dfloat','1');}catch(e){} upd();});}
const q=document.getElementById('q'); if(q){q.addEventListener('input',()=>{const v=q.value.trim().toLowerCase(); document.querySelectorAll('#t_ioc tbody tr').forEach(tr=>{tr.style.display=!v||tr.textContent.toLowerCase().includes(v)?'':'none';});});}
})();
"""
# ---------- reports (public summaries of rounds, drawn from intel/ROUND*_REPORT*.md headings only)
rounds = []
for p in sorted(glob.glob(f"{LAB}/intel/ROUND*_REPORT_*.md")) + sorted(glob.glob(f"{LAB}/intel/AUDIT_*.md")):
    name = os.path.basename(p); m = re.search(r"(\d{4}-\d{2}-\d{2})", name); d = m.group(1) if m else ""
    txt = open(p, encoding="utf-8", errors="replace").read()
    title = txt.splitlines()[0].lstrip("# ").strip() if txt else name
    # first bullet lines of the summary section, scrubbed of anything that looks like a token/phone/card
    summ = []
    for l in txt.splitlines()[1:60]:
        l = l.strip()
        if l.startswith(("-", "•")) and len(summ) < 5 and not re.search(r"\d{10,}|token|AIza|\+98|secret", l, re.I):
            summ.append(re.sub(r"`([^`]*)`", r"\1", l.lstrip("-• ").strip())[:220])
    rounds.append((d, title, summ))
rounds.sort(key=lambda r: r[0], reverse=True)

FAM_EN = {"بی‌خطر / نامرتبط": "Benign / unrelated", "مشکوک (خانوادهٔ نامشخص)": "Suspicious (unattributed)", "مزرعهٔ پیامکی": "SMS farm", "خارج از دامنه (adware)": "Out of scope (adware)", "ناشناخته": "Unknown", "packed (در حال تحلیل)": "packed (in analysis)"}
stats["families_en"] = [(FAM_EN.get(k, k), v) for k, v in stats["families"]]
PAYPAL = "https://www.paypal.com/donate/?business=LCG4V9S6NRVYU&amp;no_recurring=0&amp;item_name=%D8%A7%D8%B2+%D8%B4%D9%85%D8%A7+%D8%A8%D8%B1%D8%A7%DB%8C+%D8%AD%D9%85%D8%A7%DB%8C%D8%AA+%D8%A7%D8%B2+%D9%81%D8%B9%D8%A7%D9%84%DB%8C%D8%AA+%D9%88%D8%A8+%D8%A2%D9%85%D9%88%D8%B2+%D8%AA%D8%B4%DA%A9%D8%B1+%D9%85%DB%8C%DA%A9%D9%86%DB%8C%D9%85.&amp;currency_code=USD"
GH = "https://github.com/hregy/malvora"
NAV = {"fa": [("/", "خانه"), ("/networks/", "شبکه‌ها"), ("/iocs/", "شاخص‌های آلودگی"), ("/reports/", "گزارش‌ها"), ("/about/", "روش کار")],
       "en": [("/en/", "Home"), ("/en/networks/", "Networks"), ("/en/iocs/", "IOCs"), ("/en/reports/", "Reports"), ("/en/about/", "Methodology")]}
def alt_path(path):  # fa <-> en twin
    return path[3:] if path.startswith("/en/") else ("/en" + path if path != "/404.html" else "/en/404.html")
def nav(active, L):
    toggle = f'<a class="lang" href="{alt_path(active)}" hreflang="{"en" if L == "fa" else "fa"}" data-setlang="{"en" if L == "fa" else "fa"}" title="{"English" if L == "fa" else "فارسی"}">{"EN" if L == "fa" else "فا"}</a>'
    return '<ul>' + ''.join(f'<li><a href="{h}" class="{"active" if h == active else ""}">{t}</a></li>' for h, t in NAV[L]) + '</ul>' + toggle
def num(n, L): return fa(n) if L == "fa" else f"{n:,}"
def av(name):
    try: return hashlib.md5(open(os.path.join(OUT, "assets", name), "rb").read()).hexdigest()[:8]
    except Exception: return "1"
def kpi(v, label, cls="", L="fa"):
    return f'<div class="kpi {cls}"><b>{num(v, L)}</b><span>{label}</span></div>'
LANG_JS = r"""(function(){try{var L=document.documentElement.lang,alt=document.querySelector('a.lang'),saved=null;try{saved=localStorage.getItem('malvora_lang');}catch(e){}
var root=(location.pathname==='/'||location.pathname==='/en/');
if(saved){if(saved!==L&&alt&&root){location.replace(alt.getAttribute('href'));}return;}
if(root&&!sessionStorage.getItem('malvora_autolang')){sessionStorage.setItem('malvora_autolang','1');
var first=String((navigator.languages&&navigator.languages[0])||navigator.language||'').toLowerCase();
var want=!first?'fa':(first.indexOf('fa')===0?'fa':'en');
if(want!==L&&alt){location.replace(alt.getAttribute('href'));}}}catch(e){}})();"""
def page(path, title, desc, body, active="/", extra_head="", ld=None, L="fa"):
    url = SITE + path; alt = SITE + alt_path(path)
    ldjson = json.dumps(ld, ensure_ascii=False) if ld else ""
    dir_ = "rtl" if L == "fa" else "ltr"
    donate = ('<span>💛 این پروژه مستقل است و با حمایت شما ادامه پیدا می‌کند:</span> <a class="dbtn patreon" href="https://www.patreon.com/c/Webamooz" rel="noopener" target="_blank">حمایت در Patreon</a> <a class="dbtn paypal" href="' + PAYPAL + '" rel="noopener" target="_blank">🔹 دونیت از طریق پی‌پال</a>') if L == "fa" else \
             ('<span>💛 MALVORA is independent research and runs on your support:</span> <a class="dbtn patreon" href="https://www.patreon.com/c/Webamooz" rel="noopener" target="_blank">Support on Patreon</a> <a class="dbtn paypal" href="' + PAYPAL + '" rel="noopener" target="_blank">🔹 Donate via PayPal</a>')
    foot1 = (f'MALVORA پروژهٔ تحقیقاتی مستقل <a href="https://webamooz.com">وب‌آموز</a> برای شکار بدافزار موبایلی فارسی‌زبان است؛ گزارش‌های حذف با هویت <a href="https://scamminder.com">ScamMinder</a> ارسال می‌شود. هیچ دادهٔ شخصی قربانیان در این سایت منتشر نمی‌شود. آخرین به‌روزرسانی: {jdate(TODAY)} ({TODAY.isoformat()}).') if L == "fa" else \
            (f'MALVORA is an independent research project by <a href="https://webamooz.com">Webamooz</a> tracking Persian-language mobile malware; takedown requests are filed under <a href="https://scamminder.com">ScamMinder</a>. No victim data is ever published here. Last update: {TODAY.isoformat()}.')
    foot2 = (f'<a href="{GH}" rel="noopener" target="_blank">GitHub: فید IOC، قواعد YARA/Suricata و ابزارها</a> · <a href="/iocs/">شاخص‌های آلودگی</a> · <a href="/data/stats.json">داده‌های خام (JSON)</a> · <a href="/feed.xml">RSS</a> · <a href="/sitemap.xml">نقشهٔ سایت</a> · <a href="{alt_path(path)}" data-setlang="en">English</a>') if L == "fa" else \
            (f'<a href="{GH}" rel="noopener" target="_blank">GitHub: IOC feed, YARA/Suricata rules, tools</a> · <a href="/en/iocs/">IOCs</a> · <a href="/data/stats.json">Raw data (JSON)</a> · <a href="/feed.xml">RSS</a> · <a href="/sitemap.xml">Sitemap</a> · <a href="{alt_path(path)}" data-setlang="fa">فارسی</a>')
    wa_tag = "محققان مستقل جرایم و کلاهبرداری‌های رایانه‌ای" if L == "fa" else "Independent cybercrime & fraud researchers"
    dfl = ('<span>💛 حمایت از MALVORA</span>', 'پی‌پال', 'بستن') if L == "fa" else ('<span>💛 Support MALVORA</span>', 'PayPal', 'Close')
    return f"""<!DOCTYPE html>
<html lang="{L}" dir="{dir_}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<meta name="description" content="{html.escape(desc)}">
<link rel="canonical" href="{url}">
<link rel="alternate" hreflang="fa" href="{url if L == 'fa' else alt}"><link rel="alternate" hreflang="en" href="{url if L == 'en' else alt}"><link rel="alternate" hreflang="x-default" href="{url if L == 'fa' else alt}">
<meta name="robots" content="index,follow,max-image-preview:large">
<meta name="theme-color" content="#0e1320" media="(prefers-color-scheme: dark)"><meta name="theme-color" content="#f6f5f1" media="(prefers-color-scheme: light)">
<meta property="og:type" content="website"><meta property="og:site_name" content="MALVORA"><meta property="og:locale" content="{'fa_IR' if L == 'fa' else 'en_US'}"><meta property="og:locale:alternate" content="{'en_US' if L == 'fa' else 'fa_IR'}">
<meta property="og:title" content="{html.escape(title)}"><meta property="og:description" content="{html.escape(desc)}"><meta property="og:url" content="{url}">
<meta property="og:image" content="{SITE}/assets/og.png"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="{html.escape(title)}"><meta name="twitter:description" content="{html.escape(desc)}"><meta name="twitter:image" content="{SITE}/assets/og.png">
<link rel="icon" href="/assets/icon-32.png" sizes="32x32" type="image/png"><link rel="icon" href="/assets/icon-192.png" sizes="192x192" type="image/png"><link rel="apple-touch-icon" href="/assets/icon-180.png"><link rel="manifest" href="/manifest.webmanifest">
<link rel="alternate" type="application/rss+xml" title="MALVORA reports" href="/feed.xml">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;700;900&family=Manrope:wght@400;700;800&display=swap">
<link rel="stylesheet" href="/assets/site.css?v={hashlib.md5(CSS.encode()).hexdigest()[:8]}">
<script>{LANG_JS}</script>
{('<script type="application/ld+json">' + ldjson + '</script>') if ld else ''}
{extra_head}
</head>
<body data-v="{NOW.replace(":","").replace("-","")}" data-lang="{L}">
<div class="donate"><div class="wrap">{donate}</div></div>
<header class="top"><div class="wrap nav"><a class="logo" href="{'/' if L == 'fa' else '/en/'}" dir="ltr"><img src="/assets/mark.svg?v={av('mark.svg')}" alt="" width="34" height="36"><b>MAL<span>VORA</span></b></a><nav aria-label="{'منوی اصلی' if L == 'fa' else 'Main menu'}">{nav(active, L)}</nav></div></header>
<main class="wrap">
{body}
</main>
<footer><div class="wrap">
<div class="brands"><a class="brand" href="https://webamooz.com" rel="noopener" target="_blank" title="Webamooz"><img src="/assets/webamooz.png?v={av('webamooz.png')}" alt="Webamooz" width="44" height="46" loading="lazy"><span class="wa">{'وب‌آموز' if L == 'fa' else 'Webamooz'}<small>{wa_tag}</small></span></a><a class="brand" href="https://scamminder.com" rel="noopener" target="_blank" title="ScamMinder"><picture><source srcset="/assets/sm-logo-dark.svg?v={av('sm-logo-dark.svg')}" media="(prefers-color-scheme: dark)"><img src="/assets/sm-logo-light.svg?v={av('sm-logo-light.svg')}" alt="ScamMinder" height="46" loading="lazy"></picture></a></div>
<p>{foot1}</p>
<p>{foot2}</p>
</div></footer>
<div class="dfloat" id="dfloat" aria-hidden="true">{dfl[0]}<a class="dbtn patreon" href="https://www.patreon.com/c/Webamooz" rel="noopener" target="_blank">Patreon</a><a class="dbtn paypal" href="{PAYPAL}" rel="noopener" target="_blank">{dfl[1]}</a><button class="dclose" id="dclose" aria-label="{dfl[2]}">×</button></div>
<script src="https://cdn.jsdelivr.net/npm/<email-redacted>/dist/chart.umd.min.js" defer></script>
<script src="/assets/site.js?v={hashlib.md5(JS.encode()).hexdigest()[:8]}" defer></script>
</body></html>"""

def org_ld(L):
    return {"@context": "https://schema.org", "@type": "ResearchProject", "name": "MALVORA", "url": SITE if L == "fa" else SITE + "/en/", "logo": SITE + "/assets/malvora-logo.png", "image": SITE + "/assets/og.png", "parentOrganization": {"@type": "Organization", "name": "Webamooz", "url": "https://webamooz.com"}, "founder": {"@type": "Person", "name": "Mohammad Jorjandi"}, "inLanguage": L, "description": "رصد و تحلیل بدافزارهای موبایلی فارسی‌زبان و حذف زیرساخت آن‌ها" if L == "fa" else "Tracking Persian-language mobile malware and taking down its infrastructure"}
def dataset_ld(L):
    return {"@context": "https://schema.org", "@type": "Dataset", "name": "MALVORA — شاخص‌های آلودگی بدافزار موبایل فارسی‌زبان" if L == "fa" else "MALVORA — Persian-language mobile malware IOCs", "description": "دامنه‌ها، آی‌پی‌ها، هش نمونه‌ها و پروژه‌های Firebase مورد استفادهٔ بدافزارهای موبایلی فارسی‌زبان" if L == "fa" else "Domains, IPs, sample hashes and Firebase projects used by Persian-language Android malware", "url": SITE + ("/iocs/" if L == "fa" else "/en/iocs/"), "license": "https://creativecommons.org/licenses/by/4.0/", "creator": {"@type": "Organization", "name": "Webamooz"}, "distribution": [{"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": SITE + "/data/stats.json"}, {"@type": "DataDownload", "encodingFormat": "text/csv", "contentUrl": SITE + "/data/iocs.csv"}], "dateModified": TODAY.isoformat()}

down_pct = round(100 * td_down / max(1, len(takedown)))
NETWORKS = {"fa": [
 ("Velora / Vision", "دزدی پیامک و رمز یک‌بارمصرف بانکی؛ بزرگ‌ترین شبکه", "کارت دعوت عروسی، دهک یارانه، صیغه‌یاب، اینترنت رایگان یلدا", "اجارهٔ بدافزار (RaaS): پنل ۳۰ روزه ≈ ۸۰ دلار + نقدکردن کارت‌ها", "payload رمزشده با نام جعلی .proto؛ تنظیمات روزانه از راه دور؛ fallback ارسال پیامک به شمارهٔ موبایل وقتی سرور نیست؛ دامنهٔ C2 جداگانه وقتی VPN روشن است؛ فهرست اپ‌های صرافی رمزارز ایرانی در کد؛ stub بومی ضد-frida"),
 ("Lebeka", "جعل ابلاغیهٔ قضایی؛ آدرس سرور در گیت‌هاب", "«ابلاغیهٔ الکترونیک»، «ثنا»", "خالی‌کردن حساب با رمز دوم", "ساخته‌شده با B4A؛ دراپ آدرس C2 در فایل متنی گیت‌هاب (حذف شد)؛ هاست داخلی برای دور زدن فیلتر"),
 ("CatX", "کنترل از راه دور + سایت فیشینگ بانکی همزمان", "بخشنامه، اطلاعیهٔ اداری، کارنامهٔ ماهانه، مدارک گم‌شده", "فروش بیلدر + نقدکردن از طریق صرافی خارجی", "آیکون پنهان؛ هر ۳۰ ثانیه دستور می‌گیرد؛ کانفیگ XOR+HMAC؛ دامنه‌های Hostinger پشت Cloudflare"),
 ("Spider", "بیلدر رایگان؛ هر کسی مشتری می‌شود", "بازی، ابزار «وام»، اینترنت یلدا", "رایگان برای جذب، سپس اشتراک پنل", "فرمان از طریق Firebase Cloud Messaging؛ پنل‌ها زیر مسیر /data/<owner>/rat/<customer>/؛ ۲٬۶۰۰+ عضو کانال فروش"),
 ("funytun", "دزدی پیامک با packer و اسکنر Cloudflare", "BtcMiner، مزاحم‌یاب، کارت پستال دیجیتال", "فروش دسترسی/اجاره", "payload در zzconf_payload.bin؛ پروب IPهای لبهٔ Cloudflare و انتخاب سریع‌ترین؛ Firebase؛ TLS pinning"),
 ("Zirex / Dolatyar", "بازنویسی Kotlin ابزارهای Velora", "اپ «دولت‌یار» (یارانه)", "اجارهٔ پنل", "ktor؛ پایداری با WorkManager و SyncAdapter؛ تله‌متری روت/هوک/امولاتور به C2؛ دستورات sendsms/ussd/banksms/cardnumbers/changeicon"),
 ("xnotice / Netix", "پنل روی Cloudflare Workers؛ حذف سخت", "ابلاغیه، اعلان دولتی", "فروش دسترسی به گوشی‌های آلوده", "ذخیرهٔ دستورها در Workers KV"),
 ("مزرعهٔ پیامکی", "پخش انبوه از گوشی‌های قربانی", "بستهٔ معیشتی، جریمه، لینک مالیات، ابلاغیه", "فروش خط و پنل ارسال، دامنه‌های ارزان .click/.sbs", "دامنه‌های چندروزه؛ صفحه‌های جعلی که هم کارت می‌گیرند هم apk می‌دهند"),
], "en": [
 ("Velora / Vision", "SMS & bank-OTP stealer; the largest network", "wedding invitations, subsidy decile, dating apps, free Yalda internet", "Malware-as-a-service: 30-day panel ≈ US$80 + card cash-out", "Encrypted payload disguised as a .proto asset; daily remote settings; SMS-to-operator fallback when the server is unreachable; a separate C2 domain when a VPN is active; census of Iranian crypto-exchange apps; native anti-Frida stub"),
 ("Lebeka", "Fake judicial notice; C2 address dead-dropped on GitHub", "“electronic notice”, “Sana”", "Account draining with the second password", "Built with B4A; C2 in a GitHub text file (removed); domestic hosting to dodge filtering"),
 ("CatX", "Remote control plus a parallel bank-phishing site", "office circulars, monthly report cards, lost documents", "Builder sales + cash-out through foreign exchanges", "Hidden icon; 30-second command polling; XOR+HMAC config; Hostinger domains behind Cloudflare"),
 ("Spider", "Free builder — anyone becomes a customer", "games, “loan” tools, Yalda internet", "Free to attract, then paid panel", "Commands over Firebase Cloud Messaging; panels under /data/<owner>/rat/<customer>/; 2,600+ members in the sales channel"),
 ("funytun", "Packed SMS stealer with a Cloudflare edge scanner", "BtcMiner, caller-ID, digital postcard", "Access rental", "Payload in zzconf_payload.bin; probes Cloudflare edge IPs and keeps the fastest; Firebase; TLS pinning"),
 ("Zirex / Dolatyar", "Kotlin rewrite of the Velora tool set", "“Dolatyar” subsidy app", "Panel rental", "ktor; WorkManager + SyncAdapter persistence; root/hook/emulator telemetry to C2; commands sendsms/ussd/banksms/cardnumbers/changeicon"),
 ("xnotice / Netix", "Panel on Cloudflare Workers; hard to take down", "notices, government alerts", "Selling access to infected phones", "Commands stored in Workers KV"),
 ("SMS farm", "Mass SMS sent from victims' phones", "welfare package, fines, tax links, notices", "Selling lines & sending panels; cheap .click/.sbs domains", "Multi-day domains; pages that both harvest cards and serve the APK"),
]}
NET_KEY = {"مزرعهٔ پیامکی": "مزرعهٔ پیامکی", "SMS farm": "مزرعهٔ پیامکی"}
def bodies(L):
    fa_ = L == "fa"
    N = lambda n: num(n, L)
    K = lambda v, label, cls="": kpi(v, label, cls, L)
    if fa_:
        index_body = f"""
<div class="hero">
<p class="eyebrow">پروژهٔ تحقیقاتی MALVORA · وب‌آموز × ScamMinder</p>
<h1>شبکه‌های فیشینگ و بدافزار موبایل فارسی‌زبان — زیر ذره‌بین</h1>
<p class="lead">کاربران فایل‌های مشکوک را برای ما می‌فرستند؛ ما آن‌ها را در آزمایشگاه ایزوله اجرا می‌کنیم، سرورهای فرماندهی را پیدا می‌کنیم و برای خاموش‌کردن‌شان به میزبان‌ها و رجیسترارها گزارش می‌دهیم. این صفحه پیشرفت کار را به‌صورت عمومی نشان می‌دهد.</p>
<div class="kpis">{K(len(statics), "نمونهٔ تحلیل‌شده")}{K(len(infra), "دامنه/سرور/کانال فرماندهی", "c")}{K(len(takedown), "درخواست حذف ارسال‌شده")}{K(td_down, "زیرساخت خاموش‌شده", "g")}{K(len(fbk), "پروژهٔ Firebase مهاجمان", "c")}{K(len(wallets), "کیف‌پول رمزارز زیر نظر")}</div>
<div class="notice">⚠️ هیچ نهاد دولتی لینک کوتاه یا فایل نصبی (apk) پیامک نمی‌کند. اگر فایلی گرفته‌اید، نصبش نکنید؛ <a href="#report">برای ما بفرستید</a>.</div>
</div>
<section id="progress"><h2>روند پیشرفت</h2><p class="sub">تعداد نمونه‌های تحلیل‌شده به‌صورت تجمعی و وضعیت درخواست‌های حذف</p>
<div class="grid g2"><div class="chart"><canvas id="c_cum" aria-label="نمودار تجمعی نمونه‌های تحلیل‌شده" role="img"></canvas></div>
<div class="card"><h3>نتیجهٔ درخواست‌های حذف</h3><p>{N(td_down)} از {N(len(takedown))} هدف خاموش شد ({N(down_pct)}٪)</p><div class="prog" aria-hidden="true"><i style="width:{down_pct}%"></i></div>
<p style="margin-top:14px">بررسی زندهٔ {N(sum(hc.values()) if hc else 0)} میزبان گزارش‌شده: <span class="ok">{N(hc.get('SUSPENDED',0))} مسدودشده</span> · <span class="ok">{N(hc.get('DOWN',0)+hc.get('DEAD',0)+hc.get('ORIGIN_DOWN',0)+hc.get('CONTENT_REMOVED',0)+hc.get('PARKED',0))} خاموش</span> · {N(hc.get('FILTERED',0))} فیلتر (IR) · <span class="bad">{N(hc.get('UP',0))} هنوز بالا</span></p>
<p class="sub">حذف واقعی یعنی حذف همزمان دامنه + هاست + دراپ + پروژهٔ Firebase؛ بازی موش‌وگربه است ولی هر حذف هزینهٔ مهاجم را بالا می‌برد.</p></div></div></section>
<section id="families"><h2>خانواده‌های بدافزار</h2><p class="sub">همهٔ نمونه‌های رسیده به تفکیک نتیجه؛ «بی‌خطر / نامرتبط» یعنی کاربر فایل سالمی فرستاده و ما تأیید کردیم. Velora به‌تنهایی از همهٔ خانواده‌های دیگر بزرگ‌تر است</p>
<div class="grid g2"><div class="chart"><canvas id="c_fam" aria-label="نمودار خانواده‌ها" role="img"></canvas></div><div class="chart"><canvas id="c_rep" aria-label="گزارش‌ها به تفکیک گیرنده" role="img"></canvas></div></div>
<p style="margin-top:14px"><a href="/networks/">توضیح هر شبکه: تخصص، طعمه، مدل درآمد →</a></p></section>
<section id="telegram"><h2>رصد تلگرام</h2><p class="sub">کانال‌ها، گروه‌ها و ربات‌های فروش/پشتیبانی بدافزار که به‌صورت غیرفعال رصد می‌شوند (بدون ذکر نام). نمودار: تعداد پیام‌های روزانهٔ ثبت‌شده در ۶۰ روز گذشته</p>
<div class="kpis">{K(tg_types.get("channel",0)+tg_types.get("group",0), "کانال و گروه زیر نظر")}{K(tg_types.get("bot",0), "ربات فروش/پنل زیر نظر", "c")}{K(tg_types.get("user",0), "حساب فروشنده زیر نظر")}{K(tg_posts, "پیام ثبت‌شده در ۶۰ روز", "c")}</div>
<div class="chart"><canvas id="c_tg" aria-label="نمودار پیام‌های روزانهٔ رصدشده در تلگرام" role="img"></canvas></div></section>
<section id="packing"><h2>ترفندهای پنهان‌کاری</h2><p class="sub">نتیجهٔ sweep استاتیک روی همهٔ نمونه‌ها</p>
<div class="grid g3">
<div class="card"><b style="font-size:34px;color:var(--orange)">{N(pk.get('stub_dex',0))}</b><p>نمونه با payload رمزشده در assets (stub DEX کوچک + فایل با آنتروپی ۸٫۰)</p></div>
<div class="card"><b style="font-size:34px;color:var(--cyan)">{N(pk.get('zip_flag_trick',0))}</b><p>بیت «encrypted» جعلی روی entryهای zip — ابزارهای تحلیل خطا می‌دهند، اندروید نادیده می‌گیرد</p></div>
<div class="card"><b style="font-size:34px;color:var(--orange)">{N(pk.get('zip_overlap_trick',0))}</b><p>entryهای overlap‌شده در zip / SignatureKiller</p></div>
<div class="card"><b style="font-size:34px;color:var(--cyan)">{N(pk.get('anti_analysis',0))}</b><p>نمونه با رشته‌های تشخیص روت/امولاتور/دیباگر/هوک</p></div>
<div class="card"><b style="font-size:34px;color:var(--orange)">{N(pk.get('dex_in_asset',0))}</b><p>DEX/APK داخل asset (dropper)</p></div>
<div class="card"><b style="font-size:34px;color:var(--cyan)">{N(pk.get('packer_lib',0))}</b><p>packer تجاری با کتابخانهٔ بومی</p></div></div></section>
<section id="cards"><h2>کانال تخلیهٔ کارت — آمار تجمعی</h2><p class="sub">پیام‌های ورودی یک کانال تلگرامی تخلیهٔ کارت در هر ماه (ورود به اینترنت‌بانک، رمز یک‌بارمصرف، فرم کارت). فقط عدد؛ هیچ دادهٔ شخصی ذخیره یا منتشر نشده است.</p>
<div class="chart"><canvas id="c_cards" aria-label="نمودار ماهانهٔ کانال کارت" role="img"></canvas></div></section>
<section id="report" class="cta"><h2>فایل مشکوک گرفتید؟ نصب نکنید، برای ما بفرستید.</h2>
<p>سه نشانهٔ قطعی: اپ از لینک تلگرام/پیامک آمده نه از مارکت · اول از همه «دسترسی پیامک» می‌خواهد · بعد از نصب آیکونش غیب می‌شود.</p>
<p>اگر نصب کرده‌اید: اینترنت گوشی را قطع کنید، از گوشی دیگری رمز اینترنت‌بانک و کارت را عوض کنید، اپ را حذف کنید.</p>
<a class="btn" href="https://t.me/MALVORAdef_bot" rel="noopener">ارسال به ربات گزارش MALVORA</a></section>"""
    else:
        index_body = f"""
<div class="hero">
<p class="eyebrow">MALVORA research project · Webamooz × ScamMinder</p>
<h1>Persian-language mobile malware &amp; phishing networks — under the microscope</h1>
<p class="lead">People send us suspicious APKs; we detonate them in an isolated sinkhole lab, extract the command-and-control infrastructure and file takedown requests with hosters and registrars. This page shows the progress in public.</p>
<div class="kpis">{K(len(statics), "samples analysed")}{K(len(infra), "C2 domains / servers / channels", "c")}{K(len(takedown), "takedown requests filed")}{K(td_down, "infrastructure taken down", "g")}{K(len(fbk), "attacker Firebase projects", "c")}{K(len(wallets), "crypto wallets tracked")}</div>
<div class="notice">⚠️ No government agency sends short links or APK files by SMS. If you received one, don't install it — <a href="#report">send it to us</a>.</div>
</div>
<section id="progress"><h2>Progress</h2><p class="sub">Cumulative samples analysed and the state of takedown requests</p>
<div class="grid g2"><div class="chart"><canvas id="c_cum" aria-label="Cumulative analysed samples" role="img"></canvas></div>
<div class="card"><h3>Takedown outcome</h3><p>{N(td_down)} of {N(len(takedown))} targets are down ({N(down_pct)}%)</p><div class="prog" aria-hidden="true"><i style="width:{down_pct}%"></i></div>
<p style="margin-top:14px">Live check of {N(sum(hc.values()) if hc else 0)} reported hosts: <span class="ok">{N(hc.get('SUSPENDED',0))} suspended</span> · <span class="ok">{N(hc.get('DOWN',0)+hc.get('DEAD',0)+hc.get('ORIGIN_DOWN',0)+hc.get('CONTENT_REMOVED',0)+hc.get('PARKED',0))} down</span> · {N(hc.get('FILTERED',0))} filtered (IR) · <span class="bad">{N(hc.get('UP',0))} still up</span></p>
<p class="sub">A real takedown means domain + hosting + dead-drop + Firebase project at once; it is cat-and-mouse, but every takedown raises the attacker's cost.</p></div></div></section>
<section id="families"><h2>Malware families</h2><p class="sub">Every submitted sample by outcome; “Benign / unrelated” means a user sent a clean file and we confirmed it. Velora alone is bigger than all other families combined</p>
<div class="grid g2"><div class="chart"><canvas id="c_fam" aria-label="Families chart" role="img"></canvas></div><div class="chart"><canvas id="c_rep" aria-label="Reports by recipient" role="img"></canvas></div></div>
<p style="margin-top:14px"><a href="/en/networks/">Each network explained: speciality, lures, business model →</a></p></section>
<section id="telegram"><h2>Telegram monitoring</h2><p class="sub">Malware sales/support channels, groups and bots monitored passively (no names). Chart: messages recorded per day over the last 60 days</p>
<div class="kpis">{K(tg_types.get("channel",0)+tg_types.get("group",0), "channels & groups watched")}{K(tg_types.get("bot",0), "sales/panel bots watched", "c")}{K(tg_types.get("user",0), "seller accounts watched")}{K(tg_posts, "messages recorded in 60 days", "c")}</div>
<div class="chart"><canvas id="c_tg" aria-label="Daily Telegram messages monitored" role="img"></canvas></div></section>
<section id="packing"><h2>Evasion tricks</h2><p class="sub">Results of the static sweep over all samples</p>
<div class="grid g3">
<div class="card"><b style="font-size:34px;color:var(--orange)">{N(pk.get('stub_dex',0))}</b><p>samples with an encrypted payload in assets (tiny stub DEX + entropy-8.0 file)</p></div>
<div class="card"><b style="font-size:34px;color:var(--cyan)">{N(pk.get('zip_flag_trick',0))}</b><p>fake “encrypted” flag on zip entries — analysis tools fail, Android ignores it</p></div>
<div class="card"><b style="font-size:34px;color:var(--orange)">{N(pk.get('zip_overlap_trick',0))}</b><p>overlapped zip entries / SignatureKiller</p></div>
<div class="card"><b style="font-size:34px;color:var(--cyan)">{N(pk.get('anti_analysis',0))}</b><p>samples with root/emulator/debugger/hook detection strings</p></div>
<div class="card"><b style="font-size:34px;color:var(--orange)">{N(pk.get('dex_in_asset',0))}</b><p>DEX/APK inside an asset (dropper)</p></div>
<div class="card"><b style="font-size:34px;color:var(--cyan)">{N(pk.get('packer_lib',0))}</b><p>commercial packer with a native library</p></div></div></section>
<section id="cards"><h2>Card-draining channel — aggregate statistics</h2><p class="sub">Monthly inbound messages of one Telegram card-draining channel (internet-banking logins, OTPs, card forms). Numbers only; no personal data is stored or published.</p>
<div class="chart"><canvas id="c_cards" aria-label="Monthly card-channel volume" role="img"></canvas></div></section>
<section id="report" class="cta"><h2>Received a suspicious file? Don't install it — send it to us.</h2>
<p>Three sure signs: the app came from a Telegram/SMS link, not a store · it asks for SMS permission first · its icon disappears after install.</p>
<p>Already installed it? Turn off the phone's internet, change your banking and card passwords from another device, uninstall the app.</p>
<a class="btn" href="https://t.me/MALVORAdef_bot" rel="noopener">Send to the MALVORA report bot</a></section>"""
    # networks
    lab = {"fa": ("نمونه", "زیرساخت", "تخصص:", "طعمهٔ معمول:", "مدل درآمد:", "فنی:"), "en": ("samples", "infra", "Speciality:", "Typical lures:", "Business model:", "Technical:")}[L]
    net_cards = "".join(f"""<article class="card" id="{re.sub(r'[^a-z0-9]+','-',n.lower()).strip('-') or 'n'}">
<h3>{html.escape(n)} <span class="tag">{N(fam_counts.get(n, fam_counts.get(NET_KEY.get(n, n), 0)))} {lab[0]}</span> <span class="tag">{N(inf_fam.get(n, inf_fam.get(NET_KEY.get(n, n), 0)))} {lab[1]}</span></h3>
<p><b>{lab[2]}</b> {html.escape(spec)}</p><p><b>{lab[3]}</b> {html.escape(lure)}</p><p><b>{lab[4]}</b> {html.escape(money)}</p><p><b>{lab[5]}</b> {html.escape(tech)}</p></article>""" for n, spec, lure, money, tech in NETWORKS[L])
    if fa_:
        networks_body = f"""<div class="hero"><p class="eyebrow">نقشهٔ اکوسیستم</p><h1>یک بازار، چند تخصص</h1><p class="lead">این‌ها «یک هکر» نیستند؛ تقسیم کار دارند: یکی بدافزار می‌سازد، یکی پخش می‌کند، یکی کارت‌ها را نقد می‌کند. هر گروه یک تکهٔ زنجیره را می‌فروشد.</p></div>
<div class="grid g2">{net_cards}</div>
<section><h2>لیست قیمت بازار (مشاهده‌شده)</h2><p class="sub">قیمت‌ها از کانال‌ها و ربات‌های فروش عمومی برداشت شده؛ هیچ خریدی انجام نشده است.</p>
<div class="tablewrap"><table><tr><th>کالا / خدمت</th><th>قیمت</th><th>فروشنده</th></tr>
<tr><td>اشتراک ۳۰ روزهٔ Vision RAT</td><td>۸۰ دلار (۷۶ TRX)</td><td>Velora</td></tr><tr><td>«ریموت ۶۰ گزینه‌ای»</td><td>۵ TON (≈۸ دلار)</td><td>فروشندهٔ خرد</td></tr><tr><td>آموزش «روش شارژ دزدی»</td><td>۴۰۰ هزار تومان</td><td>کانال آموزشی</td></tr><tr><td>بیلدر Spider</td><td>رایگان + اشتراک پنل</td><td>Spider</td></tr><tr><td>دامنهٔ .click برای کیت فیشینگ</td><td>۷۴ TRX</td><td>ربات دامنه‌فروشی</td></tr></table></div></section>"""
    else:
        networks_body = f"""<div class="hero"><p class="eyebrow">Ecosystem map</p><h1>One market, many specialities</h1><p class="lead">This is not “one hacker”: there is a division of labour — one builds the malware, one distributes it, one cashes out the cards. Each group sells one link of the chain.</p></div>
<div class="grid g2">{net_cards}</div>
<section><h2>Observed market prices</h2><p class="sub">Prices were read in public sales channels and bots; nothing was purchased.</p>
<div class="tablewrap"><table><tr><th>Product / service</th><th>Price</th><th>Seller</th></tr>
<tr><td>30-day Vision RAT subscription</td><td>US$80 (76 TRX)</td><td>Velora</td></tr><tr><td>“60-option remote”</td><td>5 TON (≈ US$8)</td><td>small seller</td></tr><tr><td>“Stolen top-up” tutorial</td><td>400,000 IRR</td><td>training channel</td></tr><tr><td>Spider builder</td><td>free + panel subscription</td><td>Spider</td></tr><tr><td>.click domain for a phishing kit</td><td>74 TRX</td><td>domain-selling bot</td></tr></table></div></section>"""
    # iocs
    st_map = {"خاموش": ("خاموش", "down"), "زنده": ("زنده", "up"), "مسدود": ("مسدود", "suspended"), "فیلتر": ("فیلتر (IR)", "filtered"), "—": ("—", "—")}
    ty_map = {"دامنه": ("دامنه", "domain"), "IP": ("IP", "IP"), "Firebase": ("Firebase", "Firebase")}
    ioc_rows_html = "".join(f"<tr><td><code>{html.escape(r['ioc'])}</code></td><td>{ty_map.get(r['type'], (r['type'], r['type']))[0 if fa_ else 1]}</td><td>{html.escape(FAM_EN.get(r['family'], r['family']) if not fa_ else r['family'])}</td><td>{html.escape(r['role'])}</td><td class=\"{'ok' if r['status']=='خاموش' else 'bad' if r['status']=='زنده' else ''}\">{st_map.get(r['status'], (r['status'], r['status']))[0 if fa_ else 1]}</td></tr>" for r in iocs)
    hash_rows = "".join(f"<tr><td><code>{h}</code></td><td>{html.escape(f if fa_ else FAM_EN.get(f, f))}</td><td>{html.escape(l)}</td></tr>" for h, f, l in hashes)
    if fa_:
        iocs_body = f"""<div class="hero"><p class="eyebrow">Indicators of Compromise</p><h1>شاخص‌های آلودگی</h1><p class="lead">دامنه‌ها، آی‌پی‌ها و پروژه‌های Firebase که نمونه‌های تحلیل‌شده با آن‌ها ارتباط گرفته‌اند، به‌همراه هش نمونه‌ها. برای مدافعان، SOCها و پژوهشگران — با مجوز CC BY 4.0. وضعیت «زنده/خاموش» آخرین بررسی ماست و ممکن است تغییر کرده باشد.</p>
<p><a class="tag" href="/data/iocs.csv">دانلود CSV</a> <a class="tag" href="/data/stats.json">JSON آمار</a> <a class="tag" href="{GH}" rel="noopener" target="_blank">GitHub: STIX 2.1 + YARA + Suricata</a></p></div>
<section><h2>زیرساخت ({N(len(iocs))})</h2><input class="search" id="q" placeholder="جست‌وجو در دامنه / خانواده…" aria-label="جست‌وجو">
<div class="tablewrap"><table id="t_ioc"><thead><tr><th>شاخص</th><th>نوع</th><th>خانواده</th><th>نقش</th><th>وضعیت</th></tr></thead><tbody>{ioc_rows_html}</tbody></table></div></section>
<section><h2>هش نمونه‌ها ({N(len(hashes))})</h2><div class="tablewrap"><table id="t_hash"><thead><tr><th>SHA-256</th><th>خانواده</th><th>نام نمایشی اپ</th></tr></thead><tbody>{hash_rows}</tbody></table></div></section>"""
    else:
        iocs_body = f"""<div class="hero"><p class="eyebrow">Indicators of Compromise</p><h1>IOCs</h1><p class="lead">Domains, IPs and Firebase projects contacted by the analysed samples, plus sample hashes. For defenders, SOCs and researchers — CC BY 4.0. “up/down” is our last check and may have changed.</p>
<p><a class="tag" href="/data/iocs.csv">Download CSV</a> <a class="tag" href="/data/stats.json">Stats JSON</a> <a class="tag" href="{GH}" rel="noopener" target="_blank">GitHub: STIX 2.1 + YARA + Suricata</a></p></div>
<section><h2>Infrastructure ({N(len(iocs))})</h2><input class="search" id="q" placeholder="Search domain / family…" aria-label="Search">
<div class="tablewrap"><table id="t_ioc"><thead><tr><th>Indicator</th><th>Type</th><th>Family</th><th>Role</th><th>Status</th></tr></thead><tbody>{ioc_rows_html}</tbody></table></div></section>
<section><h2>Sample hashes ({N(len(hashes))})</h2><div class="tablewrap"><table id="t_hash"><thead><tr><th>SHA-256</th><th>Family</th><th>App label</th></tr></thead><tbody>{hash_rows}</tbody></table></div></section>"""
    # reports
    rep_html = "".join(f"""<article class="card"><p class="eyebrow">{html.escape(d)}{(' · ' + jdate(datetime.date.fromisoformat(d))) if (d and fa_) else ''}</p><h3>{html.escape(t)}</h3><ul>{''.join('<li>'+html.escape(s)+'</li>' for s in sm)}</ul></article>""" for d, t, sm in rounds)
    if fa_:
        reports_body = f"""<div class="hero"><p class="eyebrow">گزارش‌های دوره‌ای</p><h1>چه کردیم، چه شد</h1><p class="lead">خلاصهٔ عمومی هر دور تحلیل. نسخهٔ کامل فنی (با شواهد و لاگ‌ها) فقط برای ارائه‌دهندگان و پژوهشگران تأییدشده ارسال می‌شود.</p></div>
<section><div class="grid">{rep_html}</div></section>
<section><h2>چه کسانی پاسخ دادند؟</h2><p class="sub">تعداد گزارش به تفکیک گیرنده</p><div class="chart"><canvas id="c_rep2" aria-label="گزارش‌ها به تفکیک گیرنده" role="img"></canvas></div>
<div class="grid g3" style="margin-top:18px"><div class="card"><h3 class="ok">پاسخ سریع</h3><p>GitHub (حذف در یک روز)، FreeDNS، Host Sailor، PDR، OVH، Hetzner (معافیت)، Joker و Namecheap (شمارهٔ پرونده در چند ساعت)</p></div><div class="card"><h3 class="warn">کند یا سخت‌گیر</h3><p>Cloudflare فقط «اطلاع به هاست» می‌دهد؛ Hostinger مدرک را چند بار خواست؛ Dynadot فقط فرم وب با فاصلهٔ ۵ دقیقه</p></div><div class="card"><h3 class="bad">بی‌پاسخ</h3><p>ArvanCloud: چند اخطار + درخواست تعلیق حساب، بدون پاسخ</p></div></div></section>"""
    else:
        reports_body = f"""<div class="hero"><p class="eyebrow">Periodic reports</p><h1>What we did, what happened</h1><p class="lead">Public summary of each analysis round (summaries are kept in the original Persian; full English write-ups are on <a href="{GH}/tree/main/reports">GitHub</a>). The complete technical package with evidence and logs goes only to providers and vetted researchers.</p></div>
<section><div class="grid">{rep_html}</div></section>
<section><h2>Who responded?</h2><p class="sub">Takedown requests by recipient</p><div class="chart"><canvas id="c_rep2" aria-label="Reports by recipient" role="img"></canvas></div>
<div class="grid g3" style="margin-top:18px"><div class="card"><h3 class="ok">Fast</h3><p>GitHub (removed within a day), FreeDNS, Host Sailor, PDR, OVH, Hetzner (abuse exemption), Joker and Namecheap (ticket within hours)</p></div><div class="card"><h3 class="warn">Slow or demanding</h3><p>Cloudflare only “notifies the host”; Hostinger asked for evidence repeatedly; Dynadot accepts only a web form with a 5-minute cooldown</p></div><div class="card"><h3 class="bad">No answer</h3><p>ArvanCloud: several notices plus an account-suspension request, no reply</p></div></div></section>"""
    if fa_:
        about_body = f"""<div class="hero"><p class="eyebrow">روش کار</p><h1>داده چطور جمع می‌شود؟</h1><p class="lead">همه‌چیز غیرفعال و قانونی است: هیچ ورودی به پنل مهاجم، هیچ تماسی با مجرم، هیچ پرداختی. فقط تحلیل، سینک‌هول و گزارش.</p></div>
<section><div class="steps">
<div class="step"><h3>دریافت</h3><p>ربات گزارش تلگرام، ایمیل، پایش کانال‌های فروش</p></div>
<div class="step"><h3>کالبدشکافی</h3><p>باز کردن APK، یافتن سرور، کلید Firebase، ربات تلگرام؛ شکستن packerها</p></div>
<div class="step"><h3>اجرا در قفس</h3><p>نصب روی گوشی واقعیِ ایزوله با شبکهٔ سینک‌هول؛ ضبط ترافیک و حافظه</p></div>
<div class="step"><h3>ردیابی شبکه</h3><p>urlscan، RDAP، آی‌پی‌های مشترک، کیف‌پول‌ها</p></div>
<div class="step"><h3>گزارش و حذف</h3><p>رجیسترار، هاست، Cloudflare، Google، GitHub</p></div></div></section>
<section><h2>خط قرمزهای ما</h2><div class="grid g2"><div class="card"><h3 class="ok">می‌کنیم</h3><ul><li>تحلیل در محیط ایزوله و سینک‌هول</li><li>ردیابی زیرساخت و کیف‌پول از منابع عمومی</li><li>گزارش مستند به ارائه‌دهندگان</li><li>آموزش عمومی و انتشار شاخص‌های آلودگی</li></ul></div>
<div class="card"><h3 class="bad">نمی‌کنیم</h3><ul><li>ورود به پنل مهاجم، حتی با رمزی که خودش لو داده</li><li>دانلود یا نگهداری دادهٔ قربانیان؛ فقط آمار تجمعی</li><li>خرید، پرداخت یا گفت‌وگو با فروشنده‌ها</li><li>شناسایی هویت واقعی افراد یا «هک متقابل»</li></ul></div></div></section>
<section><h2>آزمایشگاه</h2><p>گوشی واقعی روت‌شده با پروفایل ضدِ فرار (سیم‌کارت/تایم‌زون ایرانی، پنهان‌سازی ابزارهای روت، grant خودکار دسترسی‌ها)، پراکسی TLS با پاسخ‌های جعلی برای سرویس‌های geo-IP، dumper بیرونی حافظه برای بیرون‌کشیدن payload رمزشده، و زنجیرهٔ خودکار urlscan/RDAP/httpcheck. ابزارها و قواعد تشخیص در <a href="{GH}">GitHub</a> منتشر شده است.</p>
<p>تماس: <a href="https://webamooz.com">webamooz.com</a> · گزارش سوءاستفاده: abuse@scamminder.com</p></section>"""
    else:
        about_body = f"""<div class="hero"><p class="eyebrow">Methodology</p><h1>How the data is collected</h1><p class="lead">Everything is passive and lawful: no logins to attacker panels, no contact with criminals, no payments. Only analysis, sinkholing and reporting.</p></div>
<section><div class="steps">
<div class="step"><h3>Intake</h3><p>Telegram report bot, e-mail, monitoring of public sales channels</p></div>
<div class="step"><h3>Dissection</h3><p>Unpacking the APK, finding the server, Firebase key, Telegram bot; breaking packers</p></div>
<div class="step"><h3>Detonation</h3><p>Install on a real, isolated phone behind a sinkhole network; traffic and memory capture</p></div>
<div class="step"><h3>Infrastructure mapping</h3><p>urlscan, RDAP, shared IPs, wallets</p></div>
<div class="step"><h3>Report &amp; takedown</h3><p>Registrar, host, Cloudflare, Google, GitHub</p></div></div></section>
<section><h2>Our red lines</h2><div class="grid g2"><div class="card"><h3 class="ok">We do</h3><ul><li>Analyse in an isolated, sinkholed environment</li><li>Track infrastructure and wallets from public sources</li><li>Send documented reports to providers</li><li>Public education and IOC publication</li></ul></div>
<div class="card"><h3 class="bad">We don't</h3><ul><li>Log in to attacker panels, even with leaked credentials</li><li>Download or keep victim data — aggregate numbers only</li><li>Buy, pay or talk to sellers</li><li>Identify real people or “hack back”</li></ul></div></div></section>
<section><h2>The lab</h2><p>A real rooted phone with an anti-evasion profile (Iranian SIM/time-zone properties, root tooling hidden, permissions pre-granted), a TLS proxy that fakes geo-IP answers, an out-of-process memory dumper to recover encrypted payloads, and an automated urlscan/RDAP/httpcheck chain. Tools and detection rules are published on <a href="{GH}">GitHub</a>.</p>
<p>Contact: <a href="https://webamooz.com">webamooz.com</a> · abuse reports: abuse@scamminder.com</p></section>"""
    return index_body, networks_body, iocs_body, reports_body, about_body

# ---------- write
os.makedirs(OUT, exist_ok=True)
for sub in ("networks", "iocs", "reports", "about", "data", "assets", "en", "en/networks", "en/iocs", "en/reports", "en/about"): os.makedirs(os.path.join(OUT, sub), exist_ok=True)
open(f"{OUT}/assets/site.css", "w", encoding="utf-8").write(CSS)
open(f"{OUT}/assets/site.js", "w", encoding="utf-8").write(JS)
json.dump(stats, open(f"{OUT}/data/stats.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
with open(f"{OUT}/data/iocs.csv", "w", encoding="utf-8") as f:
    f.write("indicator,type,family,role,last_status\n")
    for r in iocs: f.write(",".join('"' + str(r[k]).replace('"', "'") + '"' for k in ("ioc", "type", "family", "role", "status")) + "\n")
    for h, fm, l in hashes: f.write(f'"{h}","sha256","{fm}","{l.replace(chr(34), "")}",""\n')
META = {"fa": [
    ("/", "index.html", "MALVORA — رصد بدافزار و فیشینگ موبایل فارسی‌زبان | وب‌آموز", "پروژهٔ تحقیقاتی MALVORA: تحلیل بدافزارهای اندرویدی فارسی‌زبان (Velora، CatX، Lebeka، Spider…)، نقشهٔ زیرساخت مهاجمان و روند حذف آن‌ها — با آمار عمومی و شاخص‌های آلودگی."),
    ("/networks/", "networks/index.html", "شبکه‌های بدافزار موبایل ایران: تخصص، طعمه، درآمد | MALVORA", "معرفی شبکه‌های Velora/Vision، Lebeka، CatX، Spider، funytun، xnotice و مزارع پیامکی: چه می‌کنند، با چه طعمه‌ای و چطور پول درمی‌آورند."),
    ("/iocs/", "iocs/index.html", "شاخص‌های آلودگی (IOC) بدافزار موبایل فارسی‌زبان | MALVORA", "دامنه‌ها، آی‌پی‌ها، پروژه‌های Firebase و هش نمونه‌های بدافزار موبایلی فارسی‌زبان — قابل دانلود (CSV/JSON)، CC BY 4.0."),
    ("/reports/", "reports/index.html", "گزارش‌های دوره‌ای MALVORA", "خلاصهٔ عمومی هر دور تحلیل: نمونه‌های جدید، زیرساخت کشف‌شده، گزارش‌های حذف و پاسخ ارائه‌دهندگان."),
    ("/about/", "about/index.html", "روش کار آزمایشگاه MALVORA", "داده چطور جمع می‌شود: ربات گزارش، کالبدشکافی، اجرا در قفس، ردیابی شبکه، گزارش و حذف — و خط قرمزهای ما."),
], "en": [
    ("/en/", "en/index.html", "MALVORA — Persian-language mobile malware & phishing tracker | Webamooz", "MALVORA research project: analysis of Persian-language Android malware (Velora, CatX, Lebeka, Spider…), the attackers' infrastructure map and takedown progress — public statistics and IOCs."),
    ("/en/networks/", "en/networks/index.html", "Iranian mobile-malware networks: speciality, lures, revenue | MALVORA", "Velora/Vision, Lebeka, CatX, Spider, funytun, xnotice and SMS farms: what they do, which lures they use and how they make money."),
    ("/en/iocs/", "en/iocs/index.html", "IOCs — Persian-language mobile malware | MALVORA", "Domains, IPs, Firebase projects and sample hashes of Persian-language mobile malware — downloadable (CSV/JSON/STIX), CC BY 4.0."),
    ("/en/reports/", "en/reports/index.html", "MALVORA periodic reports", "Public summary of each analysis round: new samples, discovered infrastructure, takedown requests and provider responses."),
    ("/en/about/", "en/about/index.html", "MALVORA lab methodology", "How the data is collected: report bot, dissection, detonation, infrastructure mapping, reporting — and our red lines."),
]}
all_pages = []
for L in ("fa", "en"):
    bods = bodies(L); OL = org_ld(L); DL = dataset_ld(L)
    lds = [[OL, {"@context": "https://schema.org", "@type": "WebSite", "name": "MALVORA", "url": SITE, "inLanguage": L}, DL], OL, DL, OL, OL]
    for (path, fn, title, desc), body, ld in zip(META[L], bods, lds):
        open(os.path.join(OUT, fn), "w", encoding="utf-8").write(page(path, title, desc, body, active=path, ld=ld, L=L)); all_pages.append(path)
open(f"{OUT}/404.html", "w", encoding="utf-8").write(page("/404.html", "صفحه پیدا نشد | MALVORA", "صفحهٔ موردنظر وجود ندارد.", '<div class="hero"><h1>۴۰۴ — صفحه پیدا نشد</h1><p class="lead"><a href="/">بازگشت به خانه</a> · <a href="/en/">English</a></p></div>'))
open(f"{OUT}/en/404.html", "w", encoding="utf-8").write(page("/en/404.html", "Page not found | MALVORA", "This page does not exist.", '<div class="hero"><h1>404 — page not found</h1><p class="lead"><a href="/en/">Back home</a></p></div>', L="en"))
lastmod = TODAY.isoformat()
def smurl(p):
    a = alt_path(p); fa_p, en_p = (p, a) if not p.startswith("/en/") else (a, p)
    return f'<url><loc>{SITE}{p}</loc><lastmod>{lastmod}</lastmod><changefreq>{"daily" if p.rstrip("/") in ("", "/en", "/iocs", "/en/iocs") else "weekly"}</changefreq><priority>{"1.0" if p in ("/", "/en/") else "0.8"}</priority><xhtml:link rel="alternate" hreflang="fa" href="{SITE}{fa_p}"/><xhtml:link rel="alternate" hreflang="en" href="{SITE}{en_p}"/><xhtml:link rel="alternate" hreflang="x-default" href="{SITE}{fa_p}"/></url>'
open(f"{OUT}/sitemap.xml", "w", encoding="utf-8").write('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">' + "".join(smurl(p) for p in all_pages) + "</urlset>")
open(f"{OUT}/robots.txt", "w", encoding="utf-8").write(f"User-agent: *\nAllow: /\nSitemap: {SITE}/sitemap.xml\n")
open(f"{OUT}/feed.xml", "w", encoding="utf-8").write('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>MALVORA — گزارش‌ها</title><link>' + SITE + '</link><description>گزارش‌های دوره‌ای رصد بدافزار موبایل فارسی‌زبان</description><language>fa</language>' + "".join(f"<item><title>{html.escape(t)}</title><link>{SITE}/reports/#{d}</link><guid>{SITE}/reports/#{d}</guid><pubDate>{datetime.datetime.fromisoformat(d).strftime('%a, %d %b %Y 00:00:00 +0000') if d else ''}</pubDate><description>{html.escape(' · '.join(sm))}</description></item>" for d, t, sm in rounds) + "</channel></rss>")
open(f"{OUT}/manifest.webmanifest", "w", encoding="utf-8").write(json.dumps({"name": "MALVORA", "short_name": "MALVORA", "start_url": "/", "display": "standalone", "background_color": "#0e1320", "theme_color": "#0e1320", "lang": "fa", "dir": "rtl", "icons": [{"src": "/assets/icon-192.png", "sizes": "192x192", "type": "image/png"}, {"src": "/assets/icon-512.png", "sizes": "512x512", "type": "image/png"}]}, ensure_ascii=False))

open(f"{OUT}/.htaccess", "w", encoding="utf-8").write("""AddDefaultCharset UTF-8
ErrorDocument 404 /404.html
<IfModule mod_headers.c>
Header set X-Content-Type-Options "nosniff"
Header set Referrer-Policy "strict-origin-when-cross-origin"
Header set X-Frame-Options "SAMEORIGIN"
Header set Permissions-Policy "camera=(), microphone=(), geolocation=()"
<FilesMatch "\\.(css|js|png|svg|webp|json|csv)$">
Header set Cache-Control "public, max-age=3600"
</FilesMatch>
</IfModule>
<IfModule mod_deflate.c>
AddOutputFilterByType DEFLATE text/html text/css application/javascript application/json text/csv image/svg+xml
</IfModule>
""")
print("site built:", OUT, "pages", len(all_pages), "iocs", len(iocs), "hashes", len(hashes), "samples", len(statics))
