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
httpt = jload("intel/httpcheck_2026-12-11_table.json", {})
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
hc = collections.Counter(v.split()[0] for v in httpt.values()) if httpt else {}
# packer stats
pk = collections.Counter(f for r in sweep for f in r.get("flags", []))
# card channel timeline (aggregate only)
months = timeline.get("months", {})
# IOC table (public): domains / IPs with family & role; exclude legit & .ir
def ioc_rows():
    rows = []
    for i in infra:
        idv = (i.get("id") or "").strip(); k = (i.get("kind") or "").lower()
        if not idv or idv.lower() in LEGIT or idv.endswith(".ir") or "benign" in (i.get("family") or "").lower() or "out of scope" in (i.get("family") or "").lower(): continue
        if k.startswith("firebase"): typ = "Firebase"; idv = idv.replace("firebase:", "")
        elif re.match(r"^\d+\.\d+\.\d+\.\d+$", idv): typ = "IP"
        elif k in ("domain", "host", "c2", "lure", "c2-aux", "offmode-sms", "customer") or "." in idv: typ = "دامنه"
        else: continue
        live = httpt.get(idv, "")
        rows.append({"ioc": idv, "type": typ, "family": pub_family(i.get("family")), "role": re.sub(r"\s*\([0-9a-f]{8,}\)", "", (i.get("role") or "")).strip()[:70], "status": ("خاموش" if live.startswith(("DOWN", "DEAD")) else "زنده" if live.startswith("UP") else "—")})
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
@media(max-width:720px){.donate span{display:block;width:100%}.dbtn.mini{display:none}.nav ul{gap:12px}.nav a{font-size:13px}.hero{padding:34px 0 10px}table{font-size:13px}th,td{padding:7px 6px}}
"""
JS = r"""
(function(){
const fa=n=>String(n).replace(/\d/g,d=>'۰۱۲۳۴۵۶۷۸۹'[d]);
fetch('/data/stats.json?v='+(document.body.dataset.v||'0')).then(r=>r.json()).then(S=>{
 if(!window.Chart) return; Chart.defaults.font.family='Vazirmatn, Tahoma, sans-serif'; Chart.defaults.color=getComputedStyle(document.body).getPropertyValue('--body');
 const grid=getComputedStyle(document.body).getPropertyValue('--line');
 const mk=(id,cfg)=>{const el=document.getElementById(id); if(el) new Chart(el,cfg);};
 mk('c_cum',{type:'line',data:{labels:S.per_day.map(x=>x[0].slice(5)),datasets:[{label:'تجمعی',data:S.per_day.map(x=>x[2]),borderColor:'#f5a623',backgroundColor:'rgba(245,166,35,.15)',fill:true,tension:.3,pointRadius:2},{label:'روزانه',data:S.per_day.map(x=>x[1]),borderColor:'#4cc9f0',backgroundColor:'#4cc9f0',type:'bar'}]},options:{plugins:{legend:{rtl:true}},scales:{x:{grid:{color:grid}},y:{grid:{color:grid},beginAtZero:true}}}});
 mk('c_fam',{type:'bar',data:{labels:S.families.map(x=>x[0]),datasets:[{label:'نمونه',data:S.families.map(x=>x[1]),backgroundColor:S.families.map(x=>x[0].startsWith('بی‌خطر')?'#8a97b0':x[0].startsWith('Velora')?'#f5a623':'#4cc9f0'),borderRadius:6}]},options:{indexAxis:'y',plugins:{legend:{display:false}},scales:{x:{grid:{color:grid},beginAtZero:true},y:{grid:{display:false}}}}});
 const rep={type:'bar',data:{labels:S.reports_by_recipient.map(x=>x[0]),datasets:[{label:'گزارش',data:S.reports_by_recipient.map(x=>x[1]),backgroundColor:'#f5a623',borderRadius:6}]},options:{plugins:{legend:{display:false}},scales:{x:{grid:{display:false}},y:{grid:{color:grid},beginAtZero:true}}}};
 mk('c_rep',rep); mk('c_rep2',JSON.parse(JSON.stringify(rep)));
 mk('c_tg',{type:'bar',data:{labels:(S.tg_per_day||[]).map(x=>x[0].slice(5)),datasets:[{label:'پیام/روز',data:(S.tg_per_day||[]).map(x=>x[1]),backgroundColor:'#4cc9f0',borderRadius:4}]},options:{plugins:{legend:{display:false}},scales:{x:{grid:{display:false},ticks:{maxTicksLimit:12}},y:{grid:{color:grid},beginAtZero:true}}}});
 const M=Object.keys(S.card_channel_months||{}).sort(); mk('c_cards',{type:'bar',data:{labels:M,datasets:[{label:'پیام',data:M.map(m=>S.card_channel_months[m].total||0),backgroundColor:M.map(m=>(S.card_channel_months[m].total||0)>400?'#f5a623':'#4cc9f0'),borderRadius:5}]},options:{plugins:{legend:{display:false}},scales:{x:{grid:{display:false}},y:{grid:{color:grid},beginAtZero:true}}}});
}).catch(()=>{});
const df=document.getElementById('dfloat'); if(df){let closed=false; try{closed=sessionStorage.getItem('dfloat')==='1';}catch(e){}
 const upd=()=>{const on=!closed&&window.scrollY>260; df.classList.toggle('show',on); df.setAttribute('aria-hidden',on?'false':'true');};
 window.addEventListener('scroll',upd,{passive:true}); upd();
 const dc=document.getElementById('dclose'); if(dc) dc.addEventListener('click',()=>{closed=true; try{sessionStorage.setItem('dfloat','1');}catch(e){} upd();});}
const q=document.getElementById('q'); if(q){q.addEventListener('input',()=>{const v=q.value.trim().toLowerCase(); document.querySelectorAll('#t_ioc tbody tr').forEach(tr=>{tr.style.display=!v||tr.textContent.toLowerCase().includes(v)?'':'none';});});}
})();
"""
def nav(active):
    items = [("/", "خانه"), ("/networks/", "شبکه‌ها"), ("/iocs/", "شاخص‌های آلودگی"), ("/reports/", "گزارش‌ها"), ("/about/", "روش کار")]
    return '<ul>' + ''.join(f'<li><a href="{h}" class="{"active" if h == active else ""}">{t}</a></li>' for h, t in items) + '</ul>'
def page(path, title, desc, body, active="/", extra_head="", ld=None):
    url = SITE + path
    ldjson = json.dumps(ld, ensure_ascii=False) if ld else ""
    return f"""<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<meta name="description" content="{html.escape(desc)}">
<link rel="canonical" href="{url}">
<meta name="robots" content="index,follow,max-image-preview:large">
<meta name="theme-color" content="#0e1320" media="(prefers-color-scheme: dark)"><meta name="theme-color" content="#f6f5f1" media="(prefers-color-scheme: light)">
<meta property="og:type" content="website"><meta property="og:site_name" content="MALVORA"><meta property="og:locale" content="fa_IR">
<meta property="og:title" content="{html.escape(title)}"><meta property="og:description" content="{html.escape(desc)}"><meta property="og:url" content="{url}">
<meta property="og:image" content="{SITE}/assets/og.png"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="{html.escape(title)}"><meta name="twitter:description" content="{html.escape(desc)}"><meta name="twitter:image" content="{SITE}/assets/og.png">
<link rel="icon" href="/assets/icon-32.png" sizes="32x32" type="image/png"><link rel="icon" href="/assets/icon-192.png" sizes="192x192" type="image/png"><link rel="apple-touch-icon" href="/assets/icon-180.png"><link rel="manifest" href="/manifest.webmanifest">
<link rel="alternate" type="application/rss+xml" title="MALVORA گزارش‌ها" href="/feed.xml">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;700;900&display=swap">
<link rel="stylesheet" href="/assets/site.css?v={hashlib.md5(CSS.encode()).hexdigest()[:8]}">
{('<script type="application/ld+json">' + ldjson + '</script>') if ld else ''}
{extra_head}
</head>
<body data-v="{NOW.replace(":","").replace("-","")}">
<div class="donate"><div class="wrap"><span>💛 این پروژه مستقل است و با حمایت شما ادامه پیدا می‌کند:</span> <a class="dbtn patreon" href="https://www.patreon.com/c/Webamooz" rel="noopener" target="_blank">حمایت در Patreon</a> <a class="dbtn paypal" href="https://www.paypal.com/donate/?business=LCG4V9S6NRVYU&amp;no_recurring=0&amp;item_name=%D8%A7%D8%B2+%D8%B4%D9%85%D8%A7+%D8%A8%D8%B1%D8%A7%DB%8C+%D8%AD%D9%85%D8%A7%DB%8C%D8%AA+%D8%A7%D8%B2+%D9%81%D8%B9%D8%A7%D9%84%DB%8C%D8%AA+%D9%88%D8%A8+%D8%A2%D9%85%D9%88%D8%B2+%D8%AA%D8%B4%DA%A9%D8%B1+%D9%85%DB%8C%DA%A9%D9%86%DB%8C%D9%85.&amp;currency_code=USD" rel="noopener" target="_blank">🔹 دونیت از طریق پی‌پال</a></div></div>
<header class="top"><div class="wrap nav"><a class="logo" href="/" dir="ltr"><img src="/assets/mark.svg?v={av('mark.svg')}" alt="" width="34" height="36"><b>MAL<span>VORA</span></b></a><nav aria-label="منوی اصلی">{nav(active)}</nav></div></header>
<main class="wrap">
{body}
</main>
<footer><div class="wrap">
<div class="brands"><a class="brand" href="https://webamooz.com" rel="noopener" target="_blank" title="وب‌آموز"><img src="/assets/webamooz.png?v={av('webamooz.png')}" alt="وب‌آموز" width="44" height="46" loading="lazy"><span class="wa">وب‌آموز<small>محققان مستقل جرایم و کلاهبرداری‌های رایانه‌ای</small></span></a><a class="brand" href="https://scamminder.com" rel="noopener" target="_blank" title="ScamMinder"><picture><source srcset="/assets/sm-logo-dark.svg?v={av('sm-logo-dark.svg')}" media="(prefers-color-scheme: dark)"><img src="/assets/sm-logo-light.svg?v={av('sm-logo-light.svg')}" alt="ScamMinder" height="46" loading="lazy"></picture></a></div>
<p>MALVORA پروژهٔ تحقیقاتی مستقل <a href="https://webamooz.com">وب‌آموز</a> برای شکار بدافزار موبایلی فارسی‌زبان است؛ گزارش‌های حذف با هویت <a href="https://scamminder.com">ScamMinder</a> ارسال می‌شود. هیچ دادهٔ شخصی قربانیان در این سایت منتشر نمی‌شود. آخرین به‌روزرسانی: {jdate(TODAY)} ({TODAY.isoformat()}).</p>
<p><a href="https://github.com/hregy/malvora" rel="noopener" target="_blank">GitHub: فید IOC، قواعد YARA/Suricata و ابزارها</a> · <a href="/iocs/">شاخص‌های آلودگی</a> · <a href="/data/stats.json">داده‌های خام (JSON)</a> · <a href="/feed.xml">RSS</a> · <a href="/sitemap.xml">نقشهٔ سایت</a></p>
</div></footer>
<div class="dfloat" id="dfloat" aria-hidden="true"><span>💛 حمایت از MALVORA</span><a class="dbtn patreon" href="https://www.patreon.com/c/Webamooz" rel="noopener" target="_blank">Patreon</a><a class="dbtn paypal" href="https://www.paypal.com/donate/?business=LCG4V9S6NRVYU&amp;no_recurring=0&amp;item_name=%D8%A7%D8%B2+%D8%B4%D9%85%D8%A7+%D8%A8%D8%B1%D8%A7%DB%8C+%D8%AD%D9%85%D8%A7%DB%8C%D8%AA+%D8%A7%D8%B2+%D9%81%D8%B9%D8%A7%D9%84%DB%8C%D8%AA+%D9%88%D8%A8+%D8%A2%D9%85%D9%88%D8%B2+%D8%AA%D8%B4%DA%A9%D8%B1+%D9%85%DB%8C%DA%A9%D9%86%DB%8C%D9%85.&amp;currency_code=USD" rel="noopener" target="_blank">پی‌پال</a><button class="dclose" id="dclose" aria-label="بستن">×</button></div>
<script src="https://cdn.jsdelivr.net/npm/<email-redacted>/dist/chart.umd.min.js" defer></script>
<script src="/assets/site.js?v={hashlib.md5(JS.encode()).hexdigest()[:8]}" defer></script>
</body></html>"""

ORG_LD = {"@context": "https://schema.org", "@type": "ResearchProject", "name": "MALVORA", "url": SITE, "logo": SITE + "/assets/malvora-logo.png", "image": SITE + "/assets/og.png", "parentOrganization": {"@type": "Organization", "name": "Webamooz", "url": "https://webamooz.com"}, "founder": {"@type": "Person", "name": "Mohammad Jorjandi"}, "inLanguage": "fa", "description": "رصد و تحلیل بدافزارهای موبایلی فارسی‌زبان و حذف زیرساخت آن‌ها"}

def av(name):
    try: return hashlib.md5(open(os.path.join(OUT, "assets", name), "rb").read()).hexdigest()[:8]
    except Exception: return "1"
def kpi(v, label, cls=""):
    return f'<div class="kpi {cls}"><b>{fa(v)}</b><span>{label}</span></div>'

# ---------- index
down_pct = round(100 * td_down / max(1, len(takedown)))
index_body = f"""
<div class="hero">
<p class="eyebrow">پروژهٔ تحقیقاتی MALVORA · وب‌آموز × ScamMinder</p>
<h1>شبکه‌های فیشینگ و بدافزار موبایل فارسی‌زبان — زیر ذره‌بین</h1>
<p class="lead">کاربران فایل‌های مشکوک را برای ما می‌فرستند؛ ما آن‌ها را در آزمایشگاه ایزوله اجرا می‌کنیم، سرورهای فرماندهی را پیدا می‌کنیم و برای خاموش‌کردن‌شان به میزبان‌ها و رجیسترارها گزارش می‌دهیم. این صفحه پیشرفت کار را به‌صورت عمومی نشان می‌دهد.</p>
<div class="kpis">
{kpi(len(statics), "نمونهٔ تحلیل‌شده")}{kpi(len(infra), "دامنه/سرور/کانال فرماندهی", "c")}{kpi(len(takedown), "درخواست حذف ارسال‌شده")}{kpi(td_down, "زیرساخت خاموش‌شده", "g")}{kpi(len(fbk), "پروژهٔ Firebase مهاجمان", "c")}{kpi(len(wallets), "کیف‌پول رمزارز زیر نظر")}
</div>
<div class="notice">⚠️ هیچ نهاد دولتی لینک کوتاه یا فایل نصبی (apk) پیامک نمی‌کند. اگر فایلی گرفته‌اید، نصبش نکنید؛ <a href="#report">برای ما بفرستید</a>.</div>
</div>

<section id="progress">
<h2>روند پیشرفت</h2><p class="sub">تعداد نمونه‌های تحلیل‌شده به‌صورت تجمعی و وضعیت درخواست‌های حذف</p>
<div class="grid g2">
<div class="chart"><canvas id="c_cum" aria-label="نمودار تجمعی نمونه‌های تحلیل‌شده" role="img"></canvas></div>
<div class="card"><h3>نتیجهٔ درخواست‌های حذف</h3><p>{fa(td_down)} از {fa(len(takedown))} هدف خاموش شد ({fa(down_pct)}٪)</p><div class="prog" aria-hidden="true"><i style="width:{down_pct}%"></i></div>
<p style="margin-top:14px">بررسی زندهٔ {fa(sum(hc.values()) if hc else 0)} میزبان گزارش‌شده: <span class="ok">{fa(hc.get('DOWN',0)+hc.get('DEAD',0))} خاموش</span> · <span class="bad">{fa(hc.get('UP',0))} هنوز بالا</span> · {fa(hc.get('UNREACHABLE',0))} نامشخص</p>
<p class="sub">حذف واقعی یعنی حذف همزمان دامنه + هاست + دراپ + پروژهٔ Firebase؛ بازی موش‌وگربه است ولی هر حذف هزینهٔ مهاجم را بالا می‌برد.</p></div>
</div>
</section>

<section id="families">
<h2>خانواده‌های بدافزار</h2><p class="sub">همهٔ نمونه‌های رسیده به تفکیک نتیجه؛ «بی‌خطر / نامرتبط» یعنی کاربر فایل سالمی فرستاده و ما تأیید کردیم. Velora به‌تنهایی از همهٔ خانواده‌های دیگر بزرگ‌تر است</p>
<div class="grid g2">
<div class="chart"><canvas id="c_fam" aria-label="نمودار خانواده‌ها" role="img"></canvas></div>
<div class="chart"><canvas id="c_rep" aria-label="گزارش‌ها به تفکیک گیرنده" role="img"></canvas></div>
</div>
<p style="margin-top:14px"><a href="/networks/">توضیح هر شبکه: تخصص، طعمه، مدل درآمد →</a></p>
</section>

<section id="telegram">
<h2>رصد تلگرام</h2><p class="sub">کانال‌ها، گروه‌ها و ربات‌های فروش/پشتیبانی بدافزار که به‌صورت غیرفعال رصد می‌شوند (بدون ذکر نام). نمودار: تعداد پیام‌های روزانهٔ ثبت‌شده در ۶۰ روز گذشته</p>
<div class="kpis">{kpi(tg_types.get("channel",0)+tg_types.get("group",0), "کانال و گروه زیر نظر")}{kpi(tg_types.get("bot",0), "ربات فروش/پنل زیر نظر", "c")}{kpi(tg_types.get("user",0), "حساب فروشنده زیر نظر")}{kpi(tg_posts, "پیام ثبت‌شده در ۶۰ روز", "c")}</div>
<div class="chart"><canvas id="c_tg" aria-label="نمودار پیام‌های روزانهٔ رصدشده در تلگرام" role="img"></canvas></div>
</section>

<section id="packing">
<h2>ترفندهای پنهان‌کاری</h2><p class="sub">نتیجهٔ sweep استاتیک روی همهٔ نمونه‌ها</p>
<div class="grid g3">
<div class="card"><b style="font-size:34px;color:var(--orange)">{fa(pk.get('stub_dex',0))}</b><p>نمونه با payload رمزشده در assets (stub DEX کوچک + فایل با آنتروپی ۸٫۰)</p></div>
<div class="card"><b style="font-size:34px;color:var(--cyan)">{fa(pk.get('zip_flag_trick',0))}</b><p>بیت «encrypted» جعلی روی entryهای zip — ابزارهای تحلیل خطا می‌دهند، اندروید نادیده می‌گیرد</p></div>
<div class="card"><b style="font-size:34px;color:var(--orange)">{fa(pk.get('zip_overlap_trick',0))}</b><p>entryهای overlap‌شده در zip / SignatureKiller</p></div>
<div class="card"><b style="font-size:34px;color:var(--cyan)">{fa(pk.get('anti_analysis',0))}</b><p>نمونه با رشته‌های تشخیص روت/امولاتور/دیباگر/هوک</p></div>
<div class="card"><b style="font-size:34px;color:var(--orange)">{fa(pk.get('dex_in_asset',0))}</b><p>DEX/APK داخل asset (dropper)</p></div>
<div class="card"><b style="font-size:34px;color:var(--cyan)">{fa(pk.get('packer_lib',0))}</b><p>packer تجاری با کتابخانهٔ بومی</p></div>
</div>
</section>

<section id="cards">
<h2>کانال تخلیهٔ کارت — آمار تجمعی</h2><p class="sub">پیام‌های ورودی یک کانال تلگرامی تخلیهٔ کارت در هر ماه (ورود به اینترنت‌بانک، رمز یک‌بارمصرف، فرم کارت). فقط عدد؛ هیچ دادهٔ شخصی ذخیره یا منتشر نشده است.</p>
<div class="chart"><canvas id="c_cards" aria-label="نمودار ماهانهٔ کانال کارت" role="img"></canvas></div>
</section>

<section id="report" class="cta">
<h2>فایل مشکوک گرفتید؟ نصب نکنید، برای ما بفرستید.</h2>
<p>سه نشانهٔ قطعی: اپ از لینک تلگرام/پیامک آمده نه از مارکت · اول از همه «دسترسی پیامک» می‌خواهد · بعد از نصب آیکونش غیب می‌شود.</p>
<p>اگر نصب کرده‌اید: اینترنت گوشی را قطع کنید، از گوشی دیگری رمز اینترنت‌بانک و کارت را عوض کنید، اپ را حذف کنید.</p>
<a class="btn" href="https://t.me/MALVORAdef_bot" rel="noopener">ارسال به ربات گزارش MALVORA</a>
</section>
"""
INDEX_LD = [ORG_LD, {"@context": "https://schema.org", "@type": "WebSite", "name": "MALVORA", "url": SITE, "inLanguage": "fa"},
            {"@context": "https://schema.org", "@type": "Dataset", "name": "MALVORA — شاخص‌های آلودگی بدافزار موبایل فارسی‌زبان", "description": "دامنه‌ها، آی‌پی‌ها، هش نمونه‌ها و پروژه‌های Firebase مورد استفادهٔ بدافزارهای موبایلی فارسی‌زبان", "url": SITE + "/iocs/", "license": "https://creativecommons.org/licenses/by/4.0/", "creator": {"@type": "Organization", "name": "Webamooz"}, "distribution": [{"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": SITE + "/data/stats.json"}, {"@type": "DataDownload", "encodingFormat": "text/csv", "contentUrl": SITE + "/data/iocs.csv"}], "dateModified": TODAY.isoformat()}]

# ---------- networks
NETWORKS = [
 ("Velora / Vision", "دزدی پیامک و رمز یک‌بارمصرف بانکی؛ بزرگ‌ترین شبکه", "کارت دعوت عروسی، دهک یارانه، صیغه‌یاب، اینترنت رایگان یلدا", "اجارهٔ بدافزار (RaaS): پنل ۳۰ روزه ≈ ۸۰ دلار + نقدکردن کارت‌ها", "payload رمزشده با نام جعلی .proto؛ تنظیمات روزانه از راه دور؛ fallback ارسال پیامک به شمارهٔ موبایل وقتی سرور نیست؛ فهرست اپ‌های صرافی رمزارز ایرانی در کد؛ اسکن IPهای لبهٔ Cloudflare برای دور زدن فیلترینگ؛ stub بومی ضد-frida"),
 ("Lebeka", "جعل ابلاغیهٔ قضایی؛ آدرس سرور در گیت‌هاب", "«ابلاغیهٔ الکترونیک»، «ثنا»", "خالی‌کردن حساب با رمز دوم", "ساخته‌شده با B4A؛ دراپ آدرس C2 در فایل متنی گیت‌هاب (حذف شد)؛ هاست داخلی برای دور زدن فیلتر"),
 ("CatX", "کنترل از راه دور + سایت فیشینگ بانکی همزمان", "بخشنامه، اطلاعیهٔ اداری، کارنامهٔ ماهانه، مدارک گم‌شده", "فروش بیلدر + نقدکردن از طریق صرافی خارجی", "آیکون پنهان؛ هر ۳۰ ثانیه دستور می‌گیرد؛ کانفیگ XOR+HMAC؛ دامنه‌های Hostinger پشت Cloudflare"),
 ("Spider", "بیلدر رایگان؛ هر کسی مشتری می‌شود", "بازی، ابزار «وام»، اینترنت یلدا", "رایگان برای جذب، سپس اشتراک پنل", "فرمان از طریق Firebase Cloud Messaging؛ پنل‌ها زیر مسیر /data/<owner>/rat/<customer>/؛ ۲٬۶۰۰+ عضو کانال فروش"),
 ("funytun", "دزدی پیامک با packer و اسکنر Cloudflare", "BtcMiner، مزاحم‌یاب، کارت پستال دیجیتال", "فروش دسترسی/اجاره", "payload در zzconf_payload.bin؛ پروب IPهای لبهٔ Cloudflare و انتخاب سریع‌ترین؛ Firebase؛ TLS pinning"),
 ("xnotice / Netix", "پنل روی Cloudflare Workers؛ حذف سخت", "ابلاغیه، اعلان دولتی", "فروش دسترسی به گوشی‌های آلوده", "ذخیرهٔ دستورها در Workers KV"),
 ("مزارع پیامکی و طعمه‌های مالیات/قضایی", "پخش انبوه از گوشی‌های قربانی", "بستهٔ معیشتی، جریمه، لینک مالیات، ابلاغیه", "فروش خط و پنل ارسال، دامنه‌های ارزان .click/.sbs", "دامنه‌های چندروزه؛ صفحه‌های جعلی که هم کارت می‌گیرند هم apk می‌دهند"),
]
net_cards = "".join(f"""<article class="card" id="{re.sub(r'[^a-z0-9]+','-',n.lower()).strip('-') or 'n'}">
<h3>{html.escape(n)} <span class="tag">{fa(fam_counts.get(n,0))} نمونه</span> <span class="tag">{fa(inf_fam.get(n,0))} زیرساخت</span></h3>
<p><b>تخصص:</b> {html.escape(spec)}</p><p><b>طعمهٔ معمول:</b> {html.escape(lure)}</p><p><b>مدل درآمد:</b> {html.escape(money)}</p><p><b>فنی:</b> {html.escape(tech)}</p></article>""" for n, spec, lure, money, tech in NETWORKS)
networks_body = f"""<div class="hero"><p class="eyebrow">نقشهٔ اکوسیستم</p><h1>یک بازار، چند تخصص</h1><p class="lead">این‌ها «یک هکر» نیستند؛ تقسیم کار دارند: یکی بدافزار می‌سازد، یکی پخش می‌کند، یکی کارت‌ها را نقد می‌کند. هر گروه یک تکهٔ زنجیره را می‌فروشد.</p></div>
<div class="grid g2">{net_cards}</div>
<section><h2>لیست قیمت بازار (مشاهده‌شده)</h2><p class="sub">قیمت‌ها از کانال‌ها و ربات‌های فروش عمومی برداشت شده؛ هیچ خریدی انجام نشده است.</p>
<div class="tablewrap"><table><tr><th>کالا / خدمت</th><th>قیمت</th><th>فروشنده</th></tr>
<tr><td>اشتراک ۳۰ روزهٔ Vision RAT</td><td>۸۰ دلار (۷۶ TRX)</td><td>Velora</td></tr><tr><td>«ریموت ۶۰ گزینه‌ای»</td><td>۵ TON (≈۸ دلار)</td><td>فروشندهٔ خرد</td></tr><tr><td>آموزش «روش شارژ دزدی»</td><td>۴۰۰ هزار تومان</td><td>کانال آموزشی</td></tr><tr><td>بیلدر Spider</td><td>رایگان + اشتراک پنل</td><td>Spider</td></tr><tr><td>دامنهٔ .click برای کیت فیشینگ</td><td>۷۴ TRX</td><td>ربات دامنه‌فروشی</td></tr></table></div></section>"""

# ---------- iocs
ioc_rows_html = "".join(f"<tr><td><code>{html.escape(r['ioc'])}</code></td><td>{r['type']}</td><td>{html.escape(r['family'])}</td><td>{html.escape(r['role'])}</td><td class=\"{'ok' if r['status']=='خاموش' else 'bad' if r['status']=='زنده' else ''}\">{r['status']}</td></tr>" for r in iocs)
hash_rows = "".join(f"<tr><td><code>{h}</code></td><td>{html.escape(f)}</td><td>{html.escape(l)}</td></tr>" for h, f, l in hashes)
iocs_body = f"""<div class="hero"><p class="eyebrow">Indicators of Compromise</p><h1>شاخص‌های آلودگی</h1><p class="lead">دامنه‌ها، آی‌پی‌ها و پروژه‌های Firebase که نمونه‌های تحلیل‌شده با آن‌ها ارتباط گرفته‌اند، به‌همراه هش نمونه‌ها. برای مدافعان، SOCها و پژوهشگران — با مجوز CC BY 4.0. وضعیت «زنده/خاموش» آخرین بررسی ماست و ممکن است تغییر کرده باشد.</p>
<p><a class="tag" href="/data/iocs.csv">دانلود CSV</a> <a class="tag" href="/data/stats.json">JSON آمار</a> <a class="tag" href="https://github.com/hregy/malvora" rel="noopener" target="_blank">GitHub: STIX 2.1 + YARA + Suricata</a></p></div>
<section><h2>زیرساخت ({fa(len(iocs))})</h2><input class="search" id="q" placeholder="جست‌وجو در دامنه / خانواده…" aria-label="جست‌وجو">
<div class="tablewrap"><table id="t_ioc"><thead><tr><th>شاخص</th><th>نوع</th><th>خانواده</th><th>نقش</th><th>وضعیت</th></tr></thead><tbody>{ioc_rows_html}</tbody></table></div></section>
<section><h2>هش نمونه‌ها ({fa(len(hashes))})</h2><div class="tablewrap"><table id="t_hash"><thead><tr><th>SHA-256</th><th>خانواده</th><th>نام نمایشی اپ</th></tr></thead><tbody>{hash_rows}</tbody></table></div></section>"""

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
rep_html = "".join(f"""<article class="card"><p class="eyebrow">{html.escape(d)} · {jdate(datetime.date.fromisoformat(d)) if d else ''}</p><h3>{html.escape(t)}</h3><ul>{''.join('<li>'+html.escape(s)+'</li>' for s in sm)}</ul></article>""" for d, t, sm in rounds)
reports_body = f"""<div class="hero"><p class="eyebrow">گزارش‌های دوره‌ای</p><h1>چه کردیم، چه شد</h1><p class="lead">خلاصهٔ عمومی هر دور تحلیل. نسخهٔ کامل فنی (با شواهد و لاگ‌ها) فقط برای ارائه‌دهندگان و پژوهشگران تأییدشده ارسال می‌شود.</p></div>
<section><div class="grid">{rep_html}</div></section>
<section><h2>چه کسانی پاسخ دادند؟</h2><p class="sub">تعداد گزارش به تفکیک گیرنده</p><div class="chart"><canvas id="c_rep2" aria-label="گزارش‌ها به تفکیک گیرنده" role="img"></canvas></div>
<div class="grid g3" style="margin-top:18px"><div class="card"><h3 class="ok">پاسخ سریع</h3><p>GitHub (حذف در یک روز)، FreeDNS، Host Sailor، PDR، OVH، Hetzner (معافیت)، Joker و Namecheap (شمارهٔ پرونده در چند ساعت)</p></div><div class="card"><h3 class="warn">کند یا سخت‌گیر</h3><p>Cloudflare فقط «اطلاع به هاست» می‌دهد؛ Hostinger مدرک را چند بار خواست؛ Dynadot فقط فرم وب با فاصلهٔ ۵ دقیقه</p></div><div class="card"><h3 class="bad">بی‌پاسخ</h3><p>ArvanCloud: چند اخطار + درخواست تعلیق حساب، بدون پاسخ</p></div></div></section>"""

about_body = f"""<div class="hero"><p class="eyebrow">روش کار</p><h1>داده چطور جمع می‌شود؟</h1><p class="lead">همه‌چیز غیرفعال و قانونی است: هیچ ورودی به پنل مهاجم، هیچ تماسی با مجرم، هیچ پرداختی. فقط تحلیل، سینک‌هول و گزارش.</p></div>
<section><div class="steps">
<div class="step"><h3>دریافت</h3><p>ربات گزارش تلگرام، ایمیل، پایش کانال‌های فروش</p></div>
<div class="step"><h3>کالبدشکافی</h3><p>باز کردن APK، یافتن سرور، کلید Firebase، ربات تلگرام؛ شکستن packerها</p></div>
<div class="step"><h3>اجرا در قفس</h3><p>نصب روی گوشی واقعیِ ایزوله با شبکهٔ سینک‌هول؛ ضبط ترافیک و حافظه</p></div>
<div class="step"><h3>ردیابی شبکه</h3><p>urlscan، RDAP، آی‌پی‌های مشترک، کیف‌پول‌ها</p></div>
<div class="step"><h3>گزارش و حذف</h3><p>رجیسترار، هاست، Cloudflare، Google، GitHub</p></div>
</div></section>
<section><h2>خط قرمزهای ما</h2><div class="grid g2"><div class="card"><h3 class="ok">می‌کنیم</h3><ul><li>تحلیل در محیط ایزوله و سینک‌هول</li><li>ردیابی زیرساخت و کیف‌پول از منابع عمومی</li><li>گزارش مستند به ارائه‌دهندگان</li><li>آموزش عمومی و انتشار شاخص‌های آلودگی</li></ul></div>
<div class="card"><h3 class="bad">نمی‌کنیم</h3><ul><li>ورود به پنل مهاجم، حتی با رمزی که خودش لو داده</li><li>دانلود یا نگهداری دادهٔ قربانیان؛ فقط آمار تجمعی</li><li>خرید، پرداخت یا گفت‌وگو با فروشنده‌ها</li><li>شناسایی هویت واقعی افراد یا «هک متقابل»</li></ul></div></div></section>
<section><h2>آزمایشگاه</h2><p>گوشی واقعی روت‌شده با پروفایل ضدِ فرار (سیم‌کارت/تایم‌زون ایرانی، پنهان‌سازی ابزارهای روت، grant خودکار دسترسی‌ها)، پراکسی TLS با پاسخ‌های جعلی برای سرویس‌های geo-IP، dumper بیرونی حافظه برای بیرون‌کشیدن payload رمزشده، و زنجیرهٔ خودکار urlscan/RDAP/httpcheck. کد و روش برای پژوهشگران تأییدشده در دسترس است.</p>
<p>تماس: <a href="https://webamooz.com">webamooz.com</a> · گزارش سوءاستفاده: abuse@scamminder.com</p></section>"""

# ---------- write
os.makedirs(OUT, exist_ok=True)
for sub in ("networks", "iocs", "reports", "about", "data", "assets"): os.makedirs(os.path.join(OUT, sub), exist_ok=True)
open(f"{OUT}/assets/site.css", "w", encoding="utf-8").write(CSS)

open(f"{OUT}/assets/site.js", "w", encoding="utf-8").write(JS)
json.dump(stats, open(f"{OUT}/data/stats.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
with open(f"{OUT}/data/iocs.csv", "w", encoding="utf-8") as f:
    f.write("indicator,type,family,role,last_status\n")
    for r in iocs: f.write(",".join('"' + str(r[k]).replace('"', "'") + '"' for k in ("ioc", "type", "family", "role", "status")) + "\n")
    for h, fm, l in hashes: f.write(f'"{h}","sha256","{fm}","{l.replace(chr(34), "")}",""\n')
pages = [
    ("/", "index.html", "MALVORA — رصد بدافزار و فیشینگ موبایل فارسی‌زبان | وب‌آموز", "پروژهٔ تحقیقاتی MALVORA: تحلیل بدافزارهای اندرویدی فارسی‌زبان (Velora، CatX، Lebeka، Spider…)، نقشهٔ زیرساخت مهاجمان و روند حذف آن‌ها — با آمار عمومی و شاخص‌های آلودگی.", index_body, INDEX_LD),
    ("/networks/", "networks/index.html", "شبکه‌های بدافزار موبایل ایران: تخصص، طعمه، درآمد | MALVORA", "معرفی شبکه‌های Velora/Vision، Lebeka، CatX، Spider، funytun، xnotice و مزارع پیامکی: چه می‌کنند، با چه طعمه‌ای و چطور پول درمی‌آورند.", networks_body, ORG_LD),
    ("/iocs/", "iocs/index.html", "شاخص‌های آلودگی (IOC) بدافزار موبایل فارسی‌زبان | MALVORA", "دامنه‌ها، آی‌پی‌ها، پروژه‌های Firebase و هش نمونه‌های بدافزار موبایلی فارسی‌زبان — قابل دانلود (CSV/JSON)، CC BY 4.0.", iocs_body, INDEX_LD[2]),
    ("/reports/", "reports/index.html", "گزارش‌های دوره‌ای MALVORA", "خلاصهٔ عمومی هر دور تحلیل: نمونه‌های جدید، زیرساخت کشف‌شده، گزارش‌های حذف و پاسخ ارائه‌دهندگان.", reports_body, ORG_LD),
    ("/about/", "about/index.html", "روش کار آزمایشگاه MALVORA", "داده چطور جمع می‌شود: ربات گزارش، کالبدشکافی، اجرا در قفس، ردیابی شبکه، گزارش و حذف — و خط قرمزهای ما.", about_body, ORG_LD),
]
for path, fn, title, desc, body, ld in pages:
    open(os.path.join(OUT, fn), "w", encoding="utf-8").write(page(path, title, desc, body, active=path, ld=ld))
open(f"{OUT}/404.html", "w", encoding="utf-8").write(page("/404.html", "صفحه پیدا نشد | MALVORA", "صفحهٔ موردنظر وجود ندارد.", '<div class="hero"><h1>۴۰۴ — صفحه پیدا نشد</h1><p class="lead"><a href="/">بازگشت به خانه</a></p></div>'))
# sitemap / robots / feed / manifest / icons
lastmod = TODAY.isoformat()
open(f"{OUT}/sitemap.xml", "w", encoding="utf-8").write('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' + "".join(f"<url><loc>{SITE}{p}</loc><lastmod>{lastmod}</lastmod><changefreq>{'daily' if p in ('/', '/iocs/') else 'weekly'}</changefreq><priority>{'1.0' if p=='/' else '0.8'}</priority></url>" for p, *_ in pages) + "</urlset>")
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
print("site built:", OUT, "pages", len(pages), "iocs", len(iocs), "hashes", len(hashes), "samples", len(statics))
