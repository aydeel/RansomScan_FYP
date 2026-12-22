"""
threatflow.py - ThreatFlow (prototype v11, renamed from RansomScan on 23 Dec 2026)
Malicious Network Activity Early Warning System using Shannon Entropy and Random Forest Classifier.
Only names and labels changed from app11.py; the detection logic is identical.
--- app11 notes ---
app11.py - RansomScan v11 (multi-class: exfiltration / brute-force / flood)
v11 (20 Dec 2026): each flow is scored ONCE when it ends (idle 3 s, FIN/RST, or every 100 packets),
  using the same rules as pcap_extract.py v3.1; conn_rate counts connections in both directions;
  packets kept as (time, size) only; capture runs in an AsyncSniffer so Stop works with no traffic;
  logs/CSV now include the source port. Everything else is unchanged from app10.
--- earlier history ---
app7.py - RansomScan v7 (multi-class: exfiltration / brute-force / flood)
Same detection logic as app4 (5-tuple flows -> Shannon entropy -> adaptive tau gate -> Random Forest),
new "SOC console" UI + new features:
  * Threat Level gauge        * Entropy chart with live tau line (real values, not a flat 1.0)
  * Alert feed with confidence * Suspicious-hosts board
  * Working search/filter + flow detail popup (double-click a row)
  * Demo mode (synthetic traffic through your real model - no admin / Npcap needed)
  * In-app alert banner + beep  * HTML incident report + CSV export
  * Telegram credentials in Settings / env vars (NOT hard-coded) + Test button
  * Settings saved to threatflow_config.json (older ransomscan_config.json is read once if present)
v6 adds: Simulate-attack button (F9), Insights page (feature importance, entropy scatter, live confusion matrix,
  protocol mix), detect->Telegram latency, auto-saved session logs, sound toggle, shortcuts (F5 start/stop,
  F11 fullscreen, Ctrl+1..4 pages).
Requires: pip install customtkinter psutil scapy scikit-learn requests joblib
Run as Administrator for live capture.
"""
import os, csv, json, math, time, random, threading, html
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from collections import Counter, defaultdict, deque
from datetime import datetime
import customtkinter as ctk
import psutil, requests, joblib
from scapy.all import AsyncSniffer, IP, TCP, UDP, get_if_list, get_if_addr
try:
    import winsound
except ImportError:
    winsound = None

# ───────────────────────── CONFIG ─────────────────────────
import sys
if getattr(sys, "frozen", False):                    # running as ThreatFlow.exe (PyInstaller)
    APP_DIR = os.path.dirname(sys.executable)         # writable: settings and logs live next to the .exe
    RES_DIR = getattr(sys, "_MEIPASS", APP_DIR)       # read-only files bundled inside the .exe
else:
    APP_DIR = RES_DIR = os.path.dirname(os.path.abspath(__file__))
ICON_FILE = os.path.join(RES_DIR, "threatflow.ico")
MODEL_CANDIDATES = [os.path.join(APP_DIR, "model.pkl"),   # a model placed next to the .exe overrides the bundled one
                    os.path.join(RES_DIR, "model.pkl")]
CONFIG_FILE = os.path.join(APP_DIR, "threatflow_config.json")
OLD_CONFIG_FILE = os.path.join(APP_DIR, "ransomscan_config.json")   # settings from the RansomScan versions
FALLBACK_IFACE = r"\Device\NPF_{0FC5D8CC-1060-481B-9471-C62886BFD81B}"
SIM_IFACE = "__SIMULATION__"
IAT_BIN_SIZE, SIZE_BIN_SIZE = 0.001, 10
CHECK_INTERVAL, MIN_PACKETS = 2.0, 5
FLOW_IDLE, FIN_GRACE, MAX_SEGMENT, CHECK_TICK = 3.0, 1.0, 100, 0.5   # flow rules - must match pcap_extract.py
CONN_WINDOW = 10.0   # seconds - connection-rate feature window (brute-force / flood signal)
FEATURE_NAMES = ["Packet count", "Flow duration", "Size entropy", "IAT entropy", "Connection rate"]
LABEL_TITLES = {"MALICIOUS": "POSSIBLE DATA EXFILTRATION", "BRUTEFORCE": "BRUTE-FORCE LOGIN ATTEMPT",
                "FLOOD": "TRAFFIC FLOOD / DOS PATTERN"}
LABEL_ACTIONS = {"MALICIOUS": "Isolate host {src} and verify backups", "BRUTEFORCE": "Block {src} and review auth logs",
                 "FLOOD": "Rate-limit or block {src}"}

CFG = {"alpha": 1.5, "tg_enabled": False, "tg_token": "", "tg_chat": "", "cooldown": 30.0, "sound": True}
for _cfg_path in (CONFIG_FILE, OLD_CONFIG_FILE):
    try:
        with open(_cfg_path) as f: CFG.update(json.load(f))
        break
    except Exception:
        pass

def save_cfg():
    try:
        with open(CONFIG_FILE, "w") as f: json.dump(CFG, f, indent=2)
    except Exception as e:
        messagebox.showerror("Save failed", str(e))

# ───────────────────────── THEME ─────────────────────────
BG, PANEL, CARD, CARD2, BORDER = "#0A101C", "#0F1727", "#141E32", "#1B2842", "#243350"
TEXT, MUTED = "#E6EDF7", "#8493AD"
ACCENT, GREEN, RED, AMBER, BLUE = "#22D3EE", "#34D399", "#F43F5E", "#FBBF24", "#60A5FA"
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

def card(parent, **kw):
    return ctk.CTkFrame(parent, fg_color=CARD, corner_radius=14, border_width=1, border_color=BORDER, **kw)

def lbl(parent, text, size=12, bold=False, color=TEXT, **kw):
    return ctk.CTkLabel(parent, text=text, font=("Segoe UI", size, "bold" if bold else "normal"), text_color=color, **kw)

# ───────────────────────── HELPERS ─────────────────────────
def shannon_entropy(values):
    if not values: return 0.0
    n = len(values)
    return max(0.0, round(-sum((c / n) * math.log2(c / n) for c in Counter(values).values()), 4))

def discretize(values, bin_size):
    return [round(v / bin_size) for v in values] if values and bin_size > 0 else values

def tg_credentials():
    return (os.environ.get("THREATFLOW_TG_TOKEN") or os.environ.get("RANSOMSCAN_TG_TOKEN") or CFG["tg_token"],
            os.environ.get("THREATFLOW_TG_CHAT") or os.environ.get("RANSOMSCAN_TG_CHAT") or CFG["tg_chat"])

def telegram_send(text):
    token, chat = tg_credentials()
    if not (token and chat): return "no credentials set"
    try:
        r = requests.post(f"https://api.telegram.org/bot{token}/sendMessage",
                          data={"chat_id": chat, "text": text, "parse_mode": "HTML"}, timeout=5)
        return "sent" if r.ok else f"failed ({r.status_code})"
    except Exception:
        return "failed (network)"

def alert_text(r):
    conf = f"{r['conf']:.1%}" if r["conf"] is not None else "n/a"
    title = LABEL_TITLES.get(r["label"], "SUSPICIOUS ACTIVITY DETECTED")
    action = LABEL_ACTIONS.get(r["label"], "Investigate host {src}").format(src=r["src"])
    return (f"🛡 <b>ThreatFlow alert</b>\n🚨 <b>{title}</b>{' [DEMO]' if r['demo'] else ''}\n\n"
            f"🕒 <b>Time:</b> {datetime.now():%Y-%m-%d %H:%M:%S}\n"
            f"🖥 <b>Source Host:</b> {r['src']}\n🎯 <b>Destination:</b> {r['dst']}:{r['port']}\n\n"
            f"📈 <b>Detection Metrics</b>\n• Entropy (size): {r['h_size']}\n• Entropy (IAT): {r['h_iat']}\n"
            f"• Packet count: {r['count']}\n• Flow duration: {r['duration']:.0f}s\n• Connection rate: {r['conn_rate']:.0f}/10s\n\n"
            f"🌲 <b>Classifier:</b> {r['label']} (confidence {conf})\n"
            f"⚠️ <b>Action:</b> {action}")

def build_interface_list():
    names = {}
    try:
        for name, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family == 2: names[a.address] = name
    except Exception:
        pass
    out = []
    try: guids = get_if_list()
    except Exception: guids = []
    for g in guids:
        if "Loopback" in g: continue
        try: ip = get_if_addr(g)
        except Exception: ip = "0.0.0.0"
        active = bool(ip) and ip != "0.0.0.0" and not ip.startswith(("127.", "169.254."))
        friendly = names.get(ip, "Interface")
        out.append({"guid": g, "ip": ip, "active": active,
                    "label": f"{ip} — {friendly}" if active or ip != "0.0.0.0" else f"(no IP) — {friendly}"})
    out.sort(key=lambda e: (e["ip"] != "192.168.121.1", not e["active"], e["label"]))
    return out

# ───────────────────────── DETECTION CORE ─────────────────────────
class Detector:
    """Adaptive threshold tau = mu + alpha*sigma over a rolling benign baseline (entropy OR volume gate), then
    a classifier. Supports two model shapes so an old model.pkl keeps working until you retrain:
      - legacy: 4 features [count, duration, h_size, h_iat], classes 0/1            -> label BENIGN/MALICIOUS
      - v7:     5 features [count, duration, h_size, h_iat, conn_rate], string classes (e.g. BENIGN, MALICIOUS,
                BRUTEFORCE, FLOOD) -> label is whatever the model was trained with
    """
    WINDOW, WARMUP = 200, 20
    def __init__(self, model):
        self.model, self.hist, self.mu, self.sigma = model, deque(maxlen=self.WINDOW), 0.0, 0.0
        self.vhist, self.vmu, self.vsigma = deque(maxlen=self.WINDOW), 0.0, 0.0   # baseline of log(1+packet count)
        self.n_feat = getattr(model, "n_features_in_", 5) if model is not None else 5
        self.legacy = self.n_feat == 4
    @property
    def warm(self): return len(self.hist) < self.WARMUP
    @property
    def tau(self): return 0.0 if self.warm else self.mu + CFG["alpha"] * self.sigma
    @property
    def vtau(self): return 0.0 if self.warm else self.vmu + CFG["alpha"] * self.vsigma
    def gated(self, feats):
        """True if the flow trips any anomaly gate on its own (entropy, volume or connection rate).
        Such a flow is NOT added to the benign baseline even if the classifier calls it BENIGN -
        otherwise a sustained attack (e.g. a 10 MB blast) teaches the baseline that it is normal and
        tau drifts up until the attack stops being flagged (baseline poisoning)."""
        h, count, conn_rate = feats[2], feats[0], feats[4]
        return h > self.tau or math.log1p(count) > self.vtau or conn_rate > 10
    def predict(self, feats):
        h, count, conn_rate = feats[2], feats[0], feats[4]
        if not (self.warm or h > self.tau or math.log1p(count) > self.vtau or conn_rate > 10): return "BENIGN", None
        if self.model is None:                                             # heuristic fallback, no model.pkl loaded
            if conn_rate > 15: return "BRUTEFORCE", None
            if count > 500 and feats[1] < 3: return "FLOOD", None
            return ("MALICIOUS" if h > 6.0 else "BENIGN"), None
        x = feats[:4] if self.legacy else feats
        raw = self.model.predict([x])[0]
        try: conf = float(max(self.model.predict_proba([x])[0]))
        except Exception: conf = None
        label = {0: "BENIGN", 1: "MALICIOUS"}.get(raw, str(raw)) if self.legacy else str(raw)
        return label, conf
    def learn(self, h, count=1):
        self.hist.append(h); self.vhist.append(math.log1p(count))
        if not self.warm:
            n = len(self.hist); self.mu = sum(self.hist) / n
            self.sigma = math.sqrt(sum((x - self.mu) ** 2 for x in self.hist) / n)
            self.vmu = sum(self.vhist) / n; self.vsigma = math.sqrt(sum((x - self.vmu) ** 2 for x in self.vhist) / n)

def conn_key(src, dst, sport, dport):
    """(client, server, service_port) for a connection - the same for both directions.
    The server is the end with the lower port (21, 22, 80, 443, 9999 vs an ephemeral 49152+).
    Identical to pcap_extract.py, so live and offline conn_rate match."""
    if dport < sport: return (src, dst, dport)
    if sport < dport: return (dst, src, sport)
    return (min(src, dst), max(src, dst), dport)

class Engine(threading.Thread):
    """Live capture -> flows -> features -> Detector.
    app11 flow rules (identical to pcap_extract.py v3.1, so training rows and live rows are built the
    same way): each flow is scored ONCE, when it ends -
        * no packet for FLOW_IDLE s, or
        * FIN/RST seen and FIN_GRACE s passed, or
        * it holds more than MAX_SEGMENT packets at a check (scored as a segment; the same flow then
          continues as a new segment, so a long exfiltration is still caught while it is running).
    app10 re-scored every unfinished benign flow every 2 s (duplicate rows in logs and in the baseline)
    and cut flows differently depending on their label."""
    def __init__(self, on_flow, on_stats, model, iface):
        super().__init__(daemon=True)
        self.on_flow, self.on_stats, self.iface = on_flow, on_stats, iface
        self.det, self.flows, self.alerted = Detector(model), {}, {}
        self.running, self.demo = False, iface == SIM_IFACE
        self.starts = {}                     # conn_key -> deque of connection start times (conn_rate)
        self.lock = threading.Lock()         # sniffer thread adds packets, engine thread scores flows
        self.sniffer, self.error = None, None
        self.force_attack = None

    def run(self):
        self.running = True
        if self.demo: return self._simulate()
        try:
            self.sniffer = AsyncSniffer(iface=self.iface, prn=self._packet, store=False)
            self.sniffer.start()
        except Exception as e:
            self.error = str(e); self.running = False; return
        while self.running:                  # flows are checked on a timer, so they end even if traffic stops
            time.sleep(CHECK_TICK)
            self._check(time.time())
        try: self.sniffer.stop()
        except Exception: pass

    def _packet(self, pkt):
        if not self.running or IP not in pkt: return
        ip = pkt[IP]
        if ip.dst.startswith(("224.", "239.")) or ip.dst.endswith(".255"): return
        sport = dport = 0; fin = False
        if TCP in pkt: sport, dport, fin = pkt[TCP].sport, pkt[TCP].dport, bool(int(pkt[TCP].flags) & 0x05)
        elif UDP in pkt: sport, dport = pkt[UDP].sport, pkt[UDP].dport
        t, key = float(pkt.time), (ip.src, ip.dst, sport, dport, ip.proto)
        with self.lock:
            f = self.flows.get(key)
            if f is None:
                f = self.flows[key] = {"pk": [], "fin_at": None, "last": t}
                if (ip.dst, ip.src, dport, sport, ip.proto) not in self.flows:   # first direction = new connection
                    self.starts.setdefault(conn_key(ip.src, ip.dst, sport, dport), deque()).append(t)
            f["pk"].append((t, len(pkt))); f["last"] = t      # (time, size) only - far less RAM than Packet objects
            if fin and f["fin_at"] is None: f["fin_at"] = t

    def _conn_rate(self, src, dst, sport, dport, at):
        """Connections between the same client and server:port in the CONN_WINDOW s before `at`."""
        dq = self.starts.get(conn_key(src, dst, sport, dport))
        n = sum(1 for t in dq if at - CONN_WINDOW < t <= at) if dq else 0
        return float(max(1, n))           # a flow is always at least its own connection

    def _check(self, now):
        ready = []
        with self.lock:
            for k in list(self.flows):
                f = self.flows[k]
                if now - f["last"] > FLOW_IDLE or (f["fin_at"] is not None and now - f["fin_at"] > FIN_GRACE):
                    if f["pk"]: ready.append((k, f["pk"]))
                    del self.flows[k]
                elif len(f["pk"]) > MAX_SEGMENT:
                    ready.append((k, f["pk"])); f["pk"] = []
            keep = CONN_WINDOW + FLOW_IDLE + CHECK_INTERVAL + 1
            for k in list(self.starts):
                dq = self.starts[k]
                while dq and now - dq[0] > keep: dq.popleft()
                if not dq: del self.starts[k]
            feats_list = [(k, self._features(k, pk)) for k, pk in ready if len(pk) >= MIN_PACKETS]
        for k, feats in feats_list:
            self._finish(k, feats)

    def _features(self, key, pk):
        pk.sort(key=lambda x: x[0])
        ts = [p[0] for p in pk]
        iats = [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]
        return [len(pk), ts[-1] - ts[0],
                shannon_entropy(discretize([p[1] for p in pk], SIZE_BIN_SIZE)),
                shannon_entropy(discretize(iats, IAT_BIN_SIZE)),
                self._conn_rate(key[0], key[1], key[2], key[3], ts[-1])]

    def _finish(self, key, feats, truth=None):
        src, dst, sport, dport, proto = key
        label, conf = self.det.predict(feats)
        tau = self.det.tau
        if label == "BENIGN" and (self.det.warm or not self.det.gated(feats)):
            self.det.learn(feats[2], feats[0])        # only genuinely-normal flows refine the baseline
        alert, now = False, time.time()
        if label != "BENIGN" and now - self.alerted.get((src, label), 0) >= CFG["cooldown"]:
            self.alerted[(src, label)], alert = now, True
        self.on_flow({"time": datetime.now().strftime("%H:%M:%S"), "src": src, "sport": sport, "dst": dst,
                      "proto": {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, str(proto)), "port": dport,
                      "count": int(feats[0]), "duration": feats[1], "h_size": feats[2], "h_iat": feats[3],
                      "conn_rate": feats[4], "label": label, "conf": conf, "tau": tau,
                      "alert": alert, "demo": self.demo, "truth": truth, "ts": now})
        self.on_stats(self.det.mu, self.det.sigma, tau, len(self.det.hist))
        return label

    ATTACK_CYCLE = ["MALICIOUS", "BRUTEFORCE", "FLOOD"]   # auto-rotates so a passive demo still shows all three

    def _attack_feats(self, kind):
        """Synthetic feature vectors shaped like each attack type's real network signature (see docstrings)."""
        if kind == "BRUTEFORCE":   # many short SSH login attempts: small similar-sized packets, regular retries, high rate
            return ("192.168.121.1", "192.168.121.130", random.randint(49152, 65000), 22, 6), \
                   [random.randint(5, 12), random.uniform(0.1, 1.5), random.uniform(0.3, 1.5), random.uniform(0.2, 1.2),
                    random.uniform(16, 38)]
        if kind == "FLOOD":        # very many near-empty connections in a very short time (SYN-flood-like)
            return ("192.168.121.1", "192.168.121.130", random.randint(49152, 65000), 80, 6), \
                   [random.randint(3, 8), random.uniform(0.02, 0.3), random.uniform(0.1, 1.0), random.uniform(0.05, 0.8),
                    random.uniform(25, 60)]
        return ("192.168.10.25", "192.168.10.1", random.randint(49152, 65000), 445, 6), \
               [random.randint(600, 2600), random.uniform(5, 35), random.uniform(6.4, 7.9), random.uniform(5.5, 8.5),
                random.uniform(0, 2)]   # MALICIOUS (exfiltration): one sustained high-entropy flow, low connection rate

    def _simulate(self):
        inside, outside = [f"192.168.10.{i}" for i in (11, 14, 22, 31)], ["142.250.4.100", "3.173.21.63", "151.101.1.69"]
        t0 = time.time(); next_attack, attack_until, cycle_i = t0 + random.uniform(12, 20), 0, 0
        attack_kind = self.ATTACK_CYCLE[0]
        while self.running:
            now = time.time()
            if self.force_attack:
                attack_kind, attack_until, next_attack, self.force_attack = self.force_attack, now + 10, now + 10 + random.uniform(25, 40), None
            elif now >= next_attack and now > attack_until:
                attack_kind = self.ATTACK_CYCLE[cycle_i % len(self.ATTACK_CYCLE)]; cycle_i += 1
                attack_until, next_attack = now + 10, now + 10 + random.uniform(25, 40)
            if now < attack_until and random.random() < 0.6:
                key, feats = self._attack_feats(attack_kind); truth = f"attack:{attack_kind}"
            else:
                key = (random.choice(inside), random.choice(outside), random.randint(49152, 65000),
                       random.choice([443, 443, 80, 53]), random.choice([6, 6, 17]))
                feats = [random.randint(5, 70), random.uniform(0.2, 9), random.uniform(1.2, 3.4), random.uniform(0.8, 4.5),
                         random.uniform(0, 3)]
                truth = "normal"
            self._finish(key, [round(x, 4) if isinstance(x, float) else x for x in feats], truth)
            time.sleep(random.uniform(0.15, 0.45))

# ───────────────────────── APP ─────────────────────────
class ThreatFlowApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("ThreatFlow — Malicious Network Activity Early Warning System")
        if os.path.exists(ICON_FILE):                 # CustomTkinter sets its own icon after ~200 ms, so set ours after it
            self.after(300, lambda: self._set_icon())
        self.geometry("1440x880"); self.minsize(1180, 720); self.configure(fg_color=BG)
        self.model = None
        for p in MODEL_CANDIDATES:
            if os.path.exists(p):
                try: self.model = joblib.load(p); break
                except Exception: pass
        self.engine, self.running, self.start_time = None, False, None
        self.flows, self.mal, self.ben, self.threat, self.stats = [], 0, 0, 0.0, (0, 0, 0, 0)
        self.chart_data = deque(maxlen=60)
        self.hosts = defaultdict(lambda: {"flows": 0, "mal": 0})
        self.spark = {k: deque([0] * 30, maxlen=30) for k in ("flows", "anom", "cpu", "ram")}
        self._last = (0, 0); self._dirty = False; self._banner_job = None
        self.cm, self.protos, self.class_counts, self.attack_t0, self.cur_page = Counter(), Counter(), Counter(), None, "Dashboard"
        self.alert_cards, self.alert_empty = [], None
        self.interfaces = build_interface_list()
        self.iface_map = {e["label"]: e["guid"] for e in self.interfaces}
        self.selected_iface = self._default_iface()
        self.demo_var = tk.BooleanVar(value=False)
        self.search_var, self.filter_var = tk.StringVar(), tk.StringVar(value="All")
        self.search_var.trace_add("write", lambda *_: self._refresh_tree())

        self.grid_columnconfigure(1, weight=1); self.grid_rowconfigure(0, weight=1)
        self._build_sidebar()
        self.main = ctk.CTkFrame(self, fg_color="transparent")
        self.main.grid(row=0, column=1, sticky="nsew", padx=28, pady=22)
        self.main.grid_rowconfigure(0, weight=1); self.main.grid_columnconfigure(0, weight=1)
        self.pages = {n: ctk.CTkFrame(self.main, fg_color="transparent") for n in ("Dashboard", "Flow Logs", "Insights", "Settings")}
        self._build_dashboard(self.pages["Dashboard"]); self._build_logs(self.pages["Flow Logs"]); self._build_settings(self.pages["Settings"]); self._build_insights(self.pages["Insights"])
        self.switch_page("Dashboard")
        self.protocol("WM_DELETE_WINDOW", self._close)
        self.bind("<F5>", lambda e: self.toggle_monitoring()); self.bind("<F9>", lambda e: self._simulate_attack())
        self.bind("<F11>", lambda e: self.attributes("-fullscreen", not self.attributes("-fullscreen")))
        self.bind("<Escape>", lambda e: self.attributes("-fullscreen", False))
        self.bind("<Control-b>", lambda e: self._toggle_sidebar())
        for i, n in enumerate(("Dashboard", "Flow Logs", "Insights", "Settings"), 1):
            self.bind(f"<Control-Key-{i}>", lambda e, n=n: self.switch_page(n))
        self._tick(); self._ui_loop()

    def _default_iface(self):
        for e in self.interfaces:
            if e["ip"] == "192.168.121.1": return e["guid"]
        return next((e["guid"] for e in self.interfaces if e["active"]), FALLBACK_IFACE)

    def _iface_label(self):
        return next((e["label"] for e in self.interfaces if e["guid"] == self.selected_iface), "Unknown interface")

    # ───── sidebar ─────
    def _build_sidebar(self):
        sb = ctk.CTkFrame(self, width=240, corner_radius=0, fg_color=PANEL); sb.grid(row=0, column=0, sticky="nsew"); sb.grid_propagate(False)
        self.sb, self.sb_open, self._sb_w = sb, True, 240
        self.toggle_btn = ctk.CTkButton(sb, text="«", width=34, height=30, corner_radius=8, fg_color="transparent", hover_color=CARD2,
                                        text_color=MUTED, font=("Segoe UI", 16, "bold"), command=self._toggle_sidebar)
        self.toggle_btn.pack(anchor="e", padx=14, pady=(14, 0))
        self.logo_frame = logo = ctk.CTkFrame(sb, fg_color="transparent"); logo.pack(fill="x", padx=20, pady=(12, 28))
        ctk.CTkLabel(logo, text="🛡", font=("Segoe UI Emoji", 20), width=42, height=42, fg_color="#0E3A4A", corner_radius=12).pack(side="left")
        self.logo_text = t = ctk.CTkFrame(logo, fg_color="transparent"); t.pack(side="left", padx=12)
        lbl(t, "ThreatFlow", 19, True).pack(anchor="w"); lbl(t, "EARLY WARNING SYSTEM", 8, True, ACCENT).pack(anchor="w")
        self.nav, self.nav_icons = {}, {}
        for name, icon in (("Dashboard", "▦"), ("Flow Logs", "≡"), ("Insights", "◈"), ("Settings", "⚙")):
            b = ctk.CTkButton(sb, text=f"  {icon}   {name}", anchor="w", height=44, corner_radius=10, font=("Segoe UI", 14),
                              fg_color="transparent", hover_color=CARD2, text_color=MUTED, command=lambda n=name: self.switch_page(n))
            b.pack(fill="x", padx=14, pady=3); self.nav[name] = b; self.nav_icons[name] = icon
        self.foot = ctk.CTkFrame(sb, fg_color="transparent"); self.foot.pack(side="bottom", fill="x", padx=18, pady=22)
        self.dot_lbl = lbl(self.foot, "●", 16, True, MUTED)
        foot = self.foot_full = ctk.CTkFrame(self.foot, fg_color="transparent"); foot.pack(fill="x")
        self.sensor_lbl = lbl(foot, "● Sensor idle", 12, True, MUTED); self.sensor_lbl.pack(anchor="w")
        self.iface_foot = lbl(foot, self._iface_label(), 11, color=MUTED, wraplength=190, justify="left"); self.iface_foot.pack(anchor="w", pady=(4, 0))
        lbl(foot, "Model: loaded ✓" if self.model else "Model: NOT FOUND (heuristic)", 11, color=GREEN if self.model else AMBER).pack(anchor="w", pady=(4, 0))
        ctk.CTkFrame(foot, height=1, fg_color=BORDER).pack(fill="x", pady=14)
        self.clock_lbl = lbl(foot, "", 20, True); self.clock_lbl.pack(anchor="w")
        lbl(foot, "ThreatFlow Project · Security admin", 10, color=MUTED).pack(anchor="w")

    def _toggle_sidebar(self):
        self.sb_open = not self.sb_open
        self._sb_layout(self.sb_open)
        self._animate_sb(240 if self.sb_open else 72)

    def _animate_sb(self, target, step=32):
        if abs(self._sb_w - target) <= step: self._sb_w = target
        else: self._sb_w += step if target > self._sb_w else -step
        self.sb.configure(width=self._sb_w)
        if self._sb_w != target: self.after(10, self._animate_sb, target)

    def _sb_layout(self, open_):
        for name, b in self.nav.items():
            icon = self.nav_icons[name]
            b.configure(text=f"  {icon}   {name}" if open_ else icon, anchor="w" if open_ else "center", font=("Segoe UI", 14 if open_ else 20))
            b.pack(fill="x", padx=14 if open_ else 10, pady=3)
        if open_: self.logo_text.pack(side="left", padx=12)
        else: self.logo_text.pack_forget()
        self.logo_frame.pack(fill="x", padx=20 if open_ else 14, pady=(12, 28))
        self.toggle_btn.configure(text="«" if open_ else "»")
        self.toggle_btn.pack(anchor="e" if open_ else "center", padx=14 if open_ else 0, pady=(14, 0))
        if open_: self.dot_lbl.pack_forget(); self.foot_full.pack(fill="x")
        else: self.foot_full.pack_forget(); self.dot_lbl.pack(pady=4)
        self.foot.pack(side="bottom", fill="x", padx=18 if open_ else 0, pady=22)

    def switch_page(self, name):
        self.cur_page = name
        for n, b in self.nav.items():
            b.configure(fg_color="#0E3A4A" if n == name else "transparent", text_color=ACCENT if n == name else MUTED)
        for p in self.pages.values(): p.grid_forget()
        self.pages[name].grid(row=0, column=0, sticky="nsew")

    # ───── dashboard ─────
    def _build_dashboard(self, p):
        p.grid_columnconfigure((0, 1, 2, 3), weight=1, uniform="c"); p.grid_rowconfigure(3, weight=3); p.grid_rowconfigure(4, weight=2)
        head = ctk.CTkFrame(p, fg_color="transparent"); head.grid(row=0, column=0, columnspan=4, sticky="ew", pady=(0, 14))
        tt = ctk.CTkFrame(head, fg_color="transparent"); tt.pack(side="left")
        lbl(tt, "Live Overview", 28, True).pack(anchor="w"); lbl(tt, "Entropy-based pre-encryption detection on this host", 12, color=MUTED).pack(anchor="w")
        self.start_btn = ctk.CTkButton(head, text="▶  Start Monitoring", width=190, height=44, corner_radius=10, font=("Segoe UI", 14, "bold"),
                                       fg_color=GREEN, hover_color="#22B07D", text_color="#04130D", command=self.toggle_monitoring)
        self.start_btn.pack(side="right")
        self.sim_btn = ctk.CTkButton(head, text="⚡  Simulate attack", width=170, height=44, corner_radius=10, font=("Segoe UI", 13, "bold"),
                                     fg_color="#3A2A0B", hover_color="#54400F", text_color=AMBER, border_width=1, border_color=AMBER,
                                     state="disabled", command=self._simulate_attack)
        self.sim_btn.pack(side="right", padx=10)
        self.status_pill = lbl(head, "○ INACTIVE", 12, True, MUTED, fg_color=CARD, corner_radius=20, padx=16, pady=6); self.status_pill.pack(side="right", padx=14)
        self.uptime_lbl = lbl(head, "00:00:00", 14, True, MUTED, fg_color=CARD, corner_radius=20, padx=14, pady=5); self.uptime_lbl.pack(side="right")
        self.demo_sw = ctk.CTkSwitch(head, text="Demo mode", variable=self.demo_var, progress_color=AMBER, font=("Segoe UI", 12), text_color=MUTED)
        self.demo_sw.pack(side="right", padx=18)

        self.banner = ctk.CTkFrame(p, fg_color="#3A0F1E", corner_radius=12, border_width=2, border_color=RED)
        self.banner_lbl = lbl(self.banner, "", 14, True, "#FFD5DD"); self.banner_lbl.pack(side="left", padx=18, pady=12)
        ctk.CTkButton(self.banner, text="Dismiss", width=80, fg_color="transparent", border_width=1, border_color=RED, text_color="#FFD5DD",
                      hover_color="#52182A", command=lambda: self.banner.grid_remove()).pack(side="right", padx=14)
        self.banner.grid(row=1, column=0, columnspan=4, sticky="ew", pady=(0, 12)); self.banner.grid_remove()

        self.stat = {}
        for i, (key, title, color) in enumerate((("flows", "Flows analysed", ACCENT), ("anom", "Anomalies", RED), ("cpu", "CPU usage", BLUE), ("ram", "RAM usage", GREEN))):
            c = card(p); c.grid(row=2, column=i, sticky="ew", padx=(0 if i == 0 else 8, 0 if i == 3 else 8), pady=(0, 14))
            lbl(c, title, 12, color=MUTED).pack(anchor="w", padx=18, pady=(14, 0))
            row = ctk.CTkFrame(c, fg_color="transparent"); row.pack(fill="x", padx=18, pady=(2, 4))
            v = lbl(row, "0", 28, True); v.pack(side="left")
            cv = tk.Canvas(row, width=96, height=40, bg=CARD, highlightthickness=0); cv.pack(side="right")
            sub = lbl(c, " ", 11, color=MUTED); sub.pack(anchor="w", padx=18, pady=(0, 12))
            self.stat[key] = (v, sub, cv, color)

        cc = card(p); cc.grid(row=3, column=0, columnspan=3, sticky="nsew", padx=(0, 8), pady=(0, 14))
        h = ctk.CTkFrame(cc, fg_color="transparent"); h.pack(fill="x", padx=18, pady=(14, 0))
        lbl(h, "Packet-size entropy  H(X)", 15, True).pack(side="left")
        self.tau_lbl = lbl(h, "baseline warming up 0/20", 11, color=MUTED); self.tau_lbl.pack(side="right")
        self.chart = tk.Canvas(cc, bg=CARD, highlightthickness=0); self.chart.pack(fill="both", expand=True, padx=14, pady=(6, 12))
        self.chart.bind("<Configure>", lambda e: self._draw_chart())

        gc = card(p); gc.grid(row=3, column=3, sticky="nsew", padx=(8, 0), pady=(0, 14))
        lbl(gc, "Threat level", 15, True).pack(anchor="w", padx=18, pady=(14, 0))
        self.gauge = tk.Canvas(gc, bg=CARD, highlightthickness=0, height=170); self.gauge.pack(fill="both", expand=True, padx=10, pady=6)
        self.gauge.bind("<Configure>", lambda e: self._draw_gauge())
        self.gauge_sub = lbl(gc, "No threats observed", 11, color=MUTED); self.gauge_sub.pack(pady=(0, 14))

        ac = card(p); ac.grid(row=4, column=0, columnspan=2, sticky="nsew", padx=(0, 8))
        ah = ctk.CTkFrame(ac, fg_color="transparent"); ah.pack(fill="x", padx=18, pady=(14, 4))
        lbl(ah, "Alert feed", 15, True).pack(side="left")
        self.alert_count = lbl(ah, "0 alerts", 11, color=MUTED); self.alert_count.pack(side="right")
        self.lat_lbl = lbl(ah, "⏱ latency —", 11, True, MUTED); self.lat_lbl.pack(side="right", padx=14)
        self.alert_list = ctk.CTkScrollableFrame(ac, fg_color="transparent", height=120); self.alert_list.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.alert_empty = lbl(self.alert_list, "✔  No threats detected — the sensor is watching.", 12, color=MUTED); self.alert_empty.pack(pady=24)

        hc = card(p); hc.grid(row=4, column=2, columnspan=2, sticky="nsew", padx=(8, 0))
        lbl(hc, "Suspicious hosts", 15, True).pack(anchor="w", padx=18, pady=(14, 4))
        self.host_box = ctk.CTkFrame(hc, fg_color="transparent"); self.host_box.pack(fill="both", expand=True, padx=18, pady=(0, 12))

    def _set_icon(self):
        try: self.iconbitmap(ICON_FILE)
        except Exception: pass

    # ───── logs ─────
    def _build_logs(self, p):
        lbl(p, "Flow Logs", 28, True).pack(anchor="w")
        lbl(p, "Every analysed flow. Double-click a row for the full feature vector.", 12, color=MUTED).pack(anchor="w")
        bar = ctk.CTkFrame(p, fg_color="transparent"); bar.pack(fill="x", pady=12)
        ctk.CTkEntry(bar, textvariable=self.search_var, placeholder_text="🔍  Search IP, protocol, port, label…", width=340, height=36, fg_color=CARD, border_color=BORDER).pack(side="left")
        ctk.CTkSegmentedButton(bar, values=["All", "Malicious Only", "Benign Only"], variable=self.filter_var, command=lambda _: self._refresh_tree(),
                               selected_color="#0E3A4A", selected_hover_color="#12485C", unselected_color=CARD, fg_color=CARD).pack(side="left", padx=12)
        ctk.CTkButton(bar, text="Export CSV", width=110, height=36, fg_color=BLUE, hover_color="#4A8EE0", command=self.export_csv).pack(side="right")
        ctk.CTkButton(bar, text="Incident report", width=130, height=36, fg_color=CARD2, hover_color=BORDER, command=self.export_report).pack(side="right", padx=8)
        tc = card(p); tc.pack(fill="both", expand=True)
        self.flow_count_lbl = lbl(tc, "0 flows · 0 benign · 0 malicious", 12, color=MUTED); self.flow_count_lbl.pack(anchor="w", padx=18, pady=(12, 6))
        st = ttk.Style(); st.theme_use("clam")
        st.configure("Treeview", background=CARD, foreground=TEXT, fieldbackground=CARD, rowheight=34, borderwidth=0, font=("Segoe UI", 11))
        st.configure("Treeview.Heading", background=CARD2, foreground=MUTED, font=("Segoe UI", 10, "bold"), relief="flat", borderwidth=0)
        st.map("Treeview", background=[("selected", "#0E3A4A")]); st.map("Treeview.Heading", background=[("active", BORDER)])
        cols = ("Time", "Source", "Destination", "Proto", "Port", "Entropy", "Conf.", "Class")
        wrap = ctk.CTkFrame(tc, fg_color="transparent"); wrap.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings")
        for c in cols: self.tree.heading(c, text=c.upper()); self.tree.column(c, width=120, anchor="w" if c in ("Source", "Destination") else "center")
        self.tree.tag_configure("malicious", background="#3A0F1E", foreground="#FF8AA1")
        self.tree.tag_configure("bruteforce", background="#3A2A0B", foreground="#FFCF7A")
        self.tree.tag_configure("flood", background="#15233F", foreground="#9CC4FF")
        sb = ctk.CTkScrollbar(wrap, command=self.tree.yview); self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y"); self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<Double-1>", self._show_detail)

    # ───── settings ─────
    def _build_settings(self, p):
        lbl(p, "Detection Calibration", 28, True).pack(anchor="w")
        lbl(p, "Tune the adaptive threshold, capture interface and alert delivery.", 12, color=MUTED).pack(anchor="w", pady=(0, 14))
        body = ctk.CTkFrame(p, fg_color="transparent"); body.pack(fill="both", expand=True)
        body.grid_columnconfigure(0, weight=2); body.grid_columnconfigure(1, weight=1)
        L = ctk.CTkFrame(body, fg_color="transparent"); L.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        R = ctk.CTkFrame(body, fg_color="transparent"); R.grid(row=0, column=1, sticky="nsew")

        c = card(L); c.pack(fill="x", pady=(0, 10))
        lbl(c, "Network interface", 15, True).pack(anchor="w", padx=24, pady=(18, 0))
        lbl(c, "VMnet8 is the lab default; a Wi-Fi adapter captures this host's own traffic only.", 12, color=MUTED).pack(anchor="w", padx=24, pady=4)
        row = ctk.CTkFrame(c, fg_color="transparent"); row.pack(fill="x", padx=24, pady=(4, 6))
        self.iface_var = tk.StringVar(value=self._iface_label())
        self.iface_menu = ctk.CTkOptionMenu(row, values=[e["label"] for e in self.interfaces] or ["No interfaces found"], variable=self.iface_var,
                                            fg_color=CARD2, button_color=BLUE, dropdown_fg_color=CARD, command=self._on_iface)
        self.iface_menu.pack(side="left", fill="x", expand=True)
        self.refresh_btn = ctk.CTkButton(row, text="↻", width=40, fg_color=BLUE, command=self._refresh_ifaces); self.refresh_btn.pack(side="left", padx=(8, 0))
        self.iface_hint = lbl(c, "", 11, color=MUTED); self.iface_hint.pack(anchor="w", padx=24, pady=(0, 14)); self._iface_hint()

        c = card(L); c.pack(fill="x", pady=10)
        top = ctk.CTkFrame(c, fg_color="transparent"); top.pack(fill="x", padx=24, pady=(18, 0))
        lbl(top, "Sensitivity (α)", 15, True).pack(side="left")
        self.alpha_lbl = lbl(top, f"α = {CFG['alpha']:.1f}", 14, True, ACCENT); self.alpha_lbl.pack(side="right")
        lbl(c, "τ = μ + α·σ. Lower α → more flows reach the Random Forest (higher recall, more noise).", 12, color=MUTED).pack(anchor="w", padx=24, pady=4)
        sl = ctk.CTkSlider(c, from_=0.5, to=3.0, number_of_steps=25, progress_color=ACCENT, button_color=ACCENT, command=self._on_alpha)
        sl.set(CFG["alpha"]); sl.pack(fill="x", padx=24, pady=8)
        self.tau_set_lbl = lbl(c, "μ = 0.00   σ = 0.00   τ = 0.00", 11, color=MUTED); self.tau_set_lbl.pack(anchor="w", padx=24, pady=(0, 16))

        c = card(L); c.pack(fill="x", pady=10)
        lbl(c, "Telegram alerts", 15, True).pack(anchor="w", padx=24, pady=(18, 0))
        lbl(c, "Credentials stay on this PC (config file) — or set THREATFLOW_TG_TOKEN / THREATFLOW_TG_CHAT.", 12, color=MUTED).pack(anchor="w", padx=24, pady=4)
        self.tg_on = tk.BooleanVar(value=CFG["tg_enabled"])
        ctk.CTkSwitch(c, text="Send alerts to Telegram", variable=self.tg_on, progress_color=GREEN).pack(anchor="w", padx=24, pady=(8, 2))
        self.snd_on = tk.BooleanVar(value=CFG["sound"])
        ctk.CTkSwitch(c, text="Play alert sound", variable=self.snd_on, progress_color=GREEN).pack(anchor="w", padx=24, pady=(2, 8))
        self.tg_token = ctk.CTkEntry(c, placeholder_text="Bot token", show="•", fg_color=CARD2, border_color=BORDER); self.tg_token.pack(fill="x", padx=24, pady=4)
        self.tg_chat = ctk.CTkEntry(c, placeholder_text="Chat ID", fg_color=CARD2, border_color=BORDER); self.tg_chat.pack(fill="x", padx=24, pady=4)
        if CFG["tg_token"]: self.tg_token.insert(0, CFG["tg_token"])
        if CFG["tg_chat"]: self.tg_chat.insert(0, CFG["tg_chat"])
        r2 = ctk.CTkFrame(c, fg_color="transparent"); r2.pack(fill="x", padx=24, pady=(8, 16))
        ctk.CTkButton(r2, text="Send test message", width=150, fg_color=CARD2, hover_color=BORDER, command=self._tg_test).pack(side="left")
        self.tg_status = lbl(r2, "", 11, color=MUTED); self.tg_status.pack(side="left", padx=12)
        ctk.CTkButton(L, text="✓  Save configuration", height=42, fg_color=GREEN, hover_color="#22B07D", text_color="#04130D",
                      font=("Segoe UI", 14, "bold"), command=self._save_settings).pack(anchor="e", pady=10)

        c = card(R); c.pack(fill="x")
        lbl(c, "Active detection profile", 15, True).pack(anchor="w", padx=20, pady=(18, 8))
        self.prof = {}
        for k, v in (("Interface", ""), ("Analysis window", f"{CHECK_INTERVAL:.0f} s"), ("Entropy model", "Shannon · binned"),
                     ("Baseline", ""), ("Alert cooldown", f"{CFG['cooldown']:.0f} s"), ("Classifier", (f"Random Forest · {len(self.model.classes_)}-class" if hasattr(self.model, "classes_") else "Random Forest") if self.model else "heuristic (no model.pkl)")):
            f = ctk.CTkFrame(c, fg_color="transparent"); f.pack(fill="x", padx=20, pady=4)
            lbl(f, k, 12, color=MUTED).pack(side="left"); self.prof[k] = lbl(f, v, 12, True); self.prof[k].pack(side="right")
        lbl(c, "Changes apply live — no sensor restart.", 11, color=MUTED).pack(anchor="w", padx=20, pady=(10, 18))

    # ───── settings handlers ─────
    def _on_iface(self, label):
        g = self.iface_map.get(label)
        if g: self.selected_iface = g; self.iface_foot.configure(text=label); self._iface_hint()

    def _iface_hint(self):
        e = next((x for x in self.interfaces if x["guid"] == self.selected_iface), None)
        if e is None: return self.iface_hint.configure(text="")
        self.iface_hint.configure(text="● Active — has a routable IP" if e["active"] else "○ No routable IP — capture may see nothing",
                                  text_color=GREEN if e["active"] else RED)

    def _refresh_ifaces(self):
        if self.running: return messagebox.showinfo("Busy", "Stop monitoring before refreshing interfaces.")
        self.interfaces = build_interface_list(); self.iface_map = {e["label"]: e["guid"] for e in self.interfaces}
        self.iface_menu.configure(values=[e["label"] for e in self.interfaces] or ["No interfaces found"])
        self.selected_iface = self._default_iface(); self.iface_var.set(self._iface_label()); self.iface_foot.configure(text=self._iface_label()); self._iface_hint()

    def _on_alpha(self, v):
        CFG["alpha"] = round(float(v), 1); self.alpha_lbl.configure(text=f"α = {CFG['alpha']:.1f}")

    def _save_settings(self):
        CFG.update(sound=self.snd_on.get(), tg_enabled=self.tg_on.get(), tg_token=self.tg_token.get().strip(), tg_chat=self.tg_chat.get().strip())
        save_cfg(); messagebox.showinfo("Saved", "Configuration saved.")

    def _tg_test(self):
        CFG.update(tg_token=self.tg_token.get().strip(), tg_chat=self.tg_chat.get().strip())
        self.tg_status.configure(text="sending…", text_color=MUTED)
        def work():
            s = telegram_send("✅ ThreatFlow test message — alerts are working.")
            self.after(0, lambda: self.tg_status.configure(text=s, text_color=GREEN if s == "sent" else RED))
        threading.Thread(target=work, daemon=True).start()

    # ───── monitoring ─────
    def toggle_monitoring(self):
        if not self.running:
            demo = self.demo_var.get()
            self.running, self.start_time = True, time.time()
            self.flows, self.mal, self.ben, self.threat = [], 0, 0, 0.0
            self.chart_data.clear(); self.hosts.clear(); self._last = (0, 0); self.cm.clear(); self.protos.clear(); self.class_counts.clear(); self.attack_t0 = None
            self.lat_lbl.configure(text="⏱ latency —", text_color=MUTED)
            for i in self.tree.get_children(): self.tree.delete(i)
            for c in self.alert_cards: c.destroy()
            self.alert_cards = []
            if self.alert_empty is None:
                self.alert_empty = lbl(self.alert_list, "✔  No threats detected — the sensor is watching.", 12, color=MUTED); self.alert_empty.pack(pady=24)
            self.status_pill.configure(text="● DEMO — simulated traffic" if demo else f"● LIVE — {self._iface_label()[:34]}",
                                       text_color=AMBER if demo else GREEN, fg_color="#1F2A12" if demo else "#0B3326")
            self.sensor_lbl.configure(text="● Sensor online", text_color=GREEN)
            self.start_btn.configure(text="■  Stop Monitoring", fg_color=RED, hover_color="#D42E4B", text_color="white")
            for w in (self.iface_menu, self.refresh_btn, self.demo_sw): w.configure(state="disabled")
            self.sim_btn.configure(state="normal" if demo else "disabled")
            self.engine = Engine(lambda r: self.after(0, self._on_flow, r), lambda *s: setattr(self, "stats", s),
                                 self.model, SIM_IFACE if demo else self.selected_iface)
            self.engine.start()
            if not demo: self.after(2500, self._check_capture)
        else:
            self.running = False
            if self.engine: self.engine.running = False; self.engine = None
            self.status_pill.configure(text="○ INACTIVE", text_color=MUTED, fg_color=CARD)
            self.sensor_lbl.configure(text="● Sensor idle", text_color=MUTED)
            self.start_btn.configure(text="▶  Start Monitoring", fg_color=GREEN, hover_color="#22B07D", text_color="#04130D")
            for w in (self.iface_menu, self.refresh_btn, self.demo_sw): w.configure(state="normal")
            self.sim_btn.configure(state="disabled"); self._autosave()

    def _check_capture(self):
        """Tell the user if packet capture failed to start (usually: not run as Administrator / no Npcap)."""
        e = self.engine
        if not (self.running and e and not e.demo): return
        err = e.error or (getattr(e.sniffer, "exception", None) if e.sniffer else None)
        if err:
            messagebox.showerror("Capture failed", f"Packet capture could not start:\n{err}\n\n"
                                 "Run ThreatFlow as Administrator and check that Npcap is installed.")
            self.toggle_monitoring()

    def _on_flow(self, r):
        if not self.running: return
        r["id"] = len(self.flows); self.flows.append(r)
        bad = r["label"] != "BENIGN"
        self.mal += bad; self.ben += not bad
        if bad: self.class_counts[r["label"]] += 1
        h = self.hosts[r["src"]]; h["flows"] += 1; h["mal"] += bad
        self.chart_data.append((r["h_size"], bad)); self.protos[r["proto"]] += 1
        if r["truth"]:
            is_atk = str(r["truth"]).startswith("attack")
            self.cm[(is_atk, bad)] += 1
            if is_atk and (self.attack_t0 is None or r["ts"] - self.attack_t0 > 20): self.attack_t0 = r["ts"]
        if r["alert"] and self.attack_t0 is not None:
            lat = time.time() - self.attack_t0; self.attack_t0 = None
            self.lat_lbl.configure(text=f"⏱ demo detection {lat:.1f}s", text_color=GREEN if lat < 10 else AMBER)
        self.threat = min(100.0, self.threat + 25) if bad else max(0.0, self.threat - 1.5)
        if self._match(r): self._tree_insert(r, top=True)
        if r["alert"]: self._raise_alert(r)
        self._dirty = True

    def _raise_alert(self, r):
        if self.alert_empty is not None: self.alert_empty.destroy(); self.alert_empty = None
        f = ctk.CTkFrame(self.alert_list, fg_color=CARD2, corner_radius=10)
        f.pack(fill="x", padx=4, pady=4, before=self.alert_cards[0] if self.alert_cards else None)
        ctk.CTkFrame(f, width=4, fg_color=RED, corner_radius=2).pack(side="left", fill="y", padx=(8, 10), pady=8)
        b = ctk.CTkFrame(f, fg_color="transparent"); b.pack(side="left", fill="x", expand=True, pady=8)
        lbl(b, f"{r['src']}  →  {r['dst']}:{r['port']}", 13, True).pack(anchor="w")
        conf = f"{r['conf']:.1%}" if r["conf"] is not None else "n/a"
        lbl(b, f"{r['label']} · H={r['h_size']:.2f} · conf {conf} · {r['count']} pkts · {r['duration']:.0f}s", 11, color=MUTED).pack(anchor="w")
        tg = lbl(b, "Telegram: off", 11, color=MUTED); tg.pack(anchor="w")
        lbl(f, r["time"], 11, color=MUTED).pack(side="right", padx=14)
        self.alert_cards.insert(0, f)
        if len(self.alert_cards) > 25: self.alert_cards.pop().destroy()
        self.alert_count.configure(text=f"{len(self.alert_cards)} alerts")
        self.banner_lbl.configure(text=f"🚨  {LABEL_TITLES.get(r['label'], r['label'])} — {r['src']} → {r['dst']}:{r['port']}  (H={r['h_size']:.2f})")
        self.banner.grid(); self._flash(6)
        if self._banner_job: self.after_cancel(self._banner_job)
        self._banner_job = self.after(10000, self.banner.grid_remove)
        if winsound and CFG["sound"]: threading.Thread(target=lambda: (winsound.Beep(1200, 160), winsound.Beep(900, 220)), daemon=True).start()
        if CFG["tg_enabled"]:
            tg.configure(text="Telegram: sending…")
            def work():
                t0 = time.time(); s = telegram_send(alert_text(r)); took, total = time.time() - t0, time.time() - r["ts"]
                def done():
                    tg.configure(text=f"Telegram: {s}" + (f" in {took:.1f}s" if s == "sent" else ""), text_color=GREEN if s == "sent" else RED)
                    if s == "sent": self.lat_lbl.configure(text=f"⏱ detect→Telegram {total:.1f}s", text_color=GREEN if total < 10 else AMBER)
                self.after(0, done)
            threading.Thread(target=work, daemon=True).start()

    def _flash(self, n):
        if n <= 0: return self.banner.configure(border_color=RED)
        self.banner.configure(border_color="#FF9DB0" if n % 2 else RED); self.after(300, self._flash, n - 1)

    # ───── tree / logs ─────
    def _match(self, r):
        f = self.filter_var.get()
        if f == "Malicious Only" and r["label"] == "BENIGN": return False
        if f == "Benign Only" and r["label"] != "BENIGN": return False
        q = self.search_var.get().strip().lower()
        return not q or q in f"{r['src']} {r['dst']} {r['proto']} {r['port']} {r['label']}".lower()

    TAG_FOR_LABEL = {"MALICIOUS": "malicious", "BRUTEFORCE": "bruteforce", "FLOOD": "flood"}

    def _tree_insert(self, r, top=False):
        conf = f"{r['conf']:.0%}" if r["conf"] is not None else "—"
        self.tree.insert("", 0 if top else "end", iid=str(r["id"]), tags=(self.TAG_FOR_LABEL.get(r["label"], ""),),
                         values=(r["time"], r["src"], r["dst"], r["proto"], r["port"], f"{r['h_size']:.4f}", conf, r["label"]))
        kids = self.tree.get_children()
        if len(kids) > 300: self.tree.delete(kids[-1])

    def _refresh_tree(self):
        if not hasattr(self, "tree"): return
        self.tree.delete(*self.tree.get_children())
        shown = 0
        for r in reversed(self.flows):
            if self._match(r): self._tree_insert(r); shown += 1
            if shown >= 300: break

    def _show_detail(self, _=None):
        sel = self.tree.selection()
        if not sel: return
        r = self.flows[int(sel[0])]
        w = ctk.CTkToplevel(self); w.title("Flow detail"); w.geometry("440x500"); w.configure(fg_color=CARD)
        w.after(120, w.lift); w.attributes("-topmost", True)
        bad = r["label"] != "BENIGN"
        col = {"BRUTEFORCE": AMBER, "FLOOD": BLUE}.get(r["label"], RED if bad else GREEN)
        lbl(w, f"● {r['label']}", 18, True, col).pack(anchor="w", padx=24, pady=(22, 8))
        for k, v in (("Time", r["time"]), ("Source", r["src"]), ("Destination", f"{r['dst']}:{r['port']}"), ("Protocol", r["proto"]),
                     ("Packets", r["count"]), ("Duration", f"{r['duration']:.2f} s"), ("Size entropy H", f"{r['h_size']:.4f}"),
                     ("IAT entropy H", f"{r['h_iat']:.4f}"), ("Connection rate", f"{r['conn_rate']:.0f} / 10s"),
                     ("τ at the time", f"{r['tau']:.3f}" if r["tau"] else "warm-up (gate open)"),
                     ("RF confidence", f"{r['conf']:.1%}" if r["conf"] is not None else "n/a (gate closed)"),
                     ("Alert sent", "yes" if r["alert"] else "no"), ("Source", "demo" if r["demo"] else "live capture")):
            row = ctk.CTkFrame(w, fg_color="transparent"); row.pack(fill="x", padx=24, pady=3)
            lbl(row, k, 12, color=MUTED).pack(side="left"); lbl(row, str(v), 12, True).pack(side="right")
        ctk.CTkButton(w, text="Copy source IP", fg_color=CARD2, hover_color=BORDER, command=lambda: (w.clipboard_clear(), w.clipboard_append(r["src"]))).pack(pady=18)

    # ───── exports ─────
    def export_csv(self):
        if not self.flows: return messagebox.showwarning("No data", "No flows captured yet.")
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")], initialfile="ThreatFlow_Logs.csv")
        if not path: return
        keys = ["time", "src", "sport", "dst", "proto", "port", "count", "duration", "h_size", "h_iat", "conn_rate", "label", "conf", "tau"]
        with open(path, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore"); w.writeheader(); w.writerows(self.flows)
        messagebox.showinfo("Saved", f"Exported {len(self.flows)} flows.")

    def export_report(self):
        if not self.flows: return messagebox.showwarning("No data", "No flows captured yet.")
        path = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML", "*.html")], initialfile="ThreatFlow_Incident_Report.html")
        if not path: return
        top = sorted(self.hosts.items(), key=lambda kv: (-kv[1]["mal"], -kv[1]["flows"]))[:10]
        bad = [r for r in self.flows if r["label"] != "BENIGN"][-50:]
        tr = lambda cells: "<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in cells) + "</tr>"
        host_rows = "".join(tr([h, st["flows"], st["mal"]]) for h, st in top)
        bad_rows = "".join(tr([r["time"], r["src"], f'{r["dst"]}:{r["port"]}', r["label"], r["h_size"],
                               "" if r["conf"] is None else f'{r["conf"]:.1%}']) for r in bad)
        doc = (f"<html><head><meta charset='utf-8'><title>ThreatFlow report</title><style>body{{font-family:Segoe UI,Arial;margin:40px;color:#16202e}}"
               f"table{{border-collapse:collapse;width:100%;margin:12px 0}}td,th{{border:1px solid #d5dbe5;padding:6px 10px;font-size:13px}}th{{background:#eef2f8}}"
               f".k{{display:inline-block;margin-right:28px}}.k b{{font-size:26px;display:block}}</style></head><body>"
               f"<h1>ThreatFlow — Session Incident Report</h1><p>Generated {datetime.now():%Y-%m-%d %H:%M:%S} · α = {CFG['alpha']}</p>"
               f"<div><span class='k'><b>{len(self.flows)}</b>flows</span><span class='k'><b>{self.ben}</b>benign</span>"
               f"<span class='k'><b style='color:#d11d46'>{self.mal}</b>malicious</span></div>"
               f"<h2>Top hosts</h2><table><tr><th>Host</th><th>Flows</th><th>Malicious</th></tr>{host_rows}</table>"
               f"<h2>Latest detected flows</h2><table><tr><th>Time</th><th>Source</th><th>Destination</th><th>Type</th><th>H(size)</th><th>Conf.</th></tr>"
               f"{bad_rows}</table>"
               f"<p>Recommended action: isolate the listed hosts and verify backups.</p></body></html>")
        with open(path, "w", encoding="utf-8") as f: f.write(doc)
        messagebox.showinfo("Saved", "Incident report exported.")

    # ───── drawing ─────
    def _draw_spark(self, cv, data, color):
        cv.delete("all"); n, mx = len(data), max(max(data), 1)
        pts = [(i * 94 / (n - 1) + 1, 37 - (v / mx) * 32) for i, v in enumerate(data)]
        cv.create_line(*[c for p in pts for c in p], fill=color, width=2, smooth=True)

    def _draw_gauge(self):
        c = self.gauge; c.delete("all"); w, h = c.winfo_width(), c.winfo_height()
        if w < 60: return
        s = self.threat; col = GREEN if s < 25 else AMBER if s < 60 else RED
        level = "SAFE" if s < 25 else "ELEVATED" if s < 60 else "CRITICAL"
        r = min(w / 2 - 14, h - 40); cx, cy = w / 2, h - 28
        box = (cx - r, cy - r, cx + r, cy + r)
        c.create_arc(*box, start=180, extent=-180, style="arc", width=14, outline=BORDER)
        if s > 0: c.create_arc(*box, start=180, extent=-1.8 * s, style="arc", width=14, outline=col)
        c.create_text(cx, cy - r * 0.35, text=f"{int(s)}", fill=TEXT, font=("Segoe UI", 30, "bold"))
        c.create_text(cx, cy - 2, text=level, fill=col, font=("Segoe UI", 12, "bold"))
        self.gauge_sub.configure(text="No threats observed" if not self.mal else f"{self.mal} malicious flows this session")

    def _draw_chart(self):
        c = self.chart; c.delete("all"); w, h = c.winfo_width(), c.winfo_height()
        if w < 80 or h < 60: return
        pl, pr, pt, pb, ymax, N = 34, 12, 10, 8, 8.0, 60
        Y = lambda v: pt + (h - pt - pb) * (1 - min(v, ymax) / ymax)
        for g in range(0, 9, 2):
            c.create_line(pl, Y(g), w - pr, Y(g), fill=BORDER); c.create_text(pl - 8, Y(g), text=str(g), fill=MUTED, font=("Segoe UI", 9), anchor="e")
        data = list(self.chart_data)
        if not data:
            return c.create_text(w / 2, h / 2, text="Press Start Monitoring to see live entropy", fill=MUTED, font=("Segoe UI", 12))
        X = lambda i: pl + (w - pl - pr) * (N - len(data) + i) / (N - 1)
        tau = self.stats[2] if len(self.stats) > 2 else 0
        if tau > 0:
            c.create_line(pl, Y(tau), w - pr, Y(tau), fill=AMBER, dash=(6, 4), width=1)
            c.create_text(w - pr - 4, Y(tau) - 9, text=f"τ = {tau:.2f}", fill=AMBER, font=("Segoe UI", 9, "bold"), anchor="e")
        if len(data) > 1: c.create_line(*[v for i, (e, _) in enumerate(data) for v in (X(i), Y(e))], fill=ACCENT, width=2, smooth=True)
        for i, (e, bad) in enumerate(data):
            if bad: c.create_oval(X(i) - 5, Y(e) - 5, X(i) + 5, Y(e) + 5, fill=RED, outline="#FFD5DD")

    def _draw_hosts(self):
        for ch in self.host_box.winfo_children(): ch.destroy()
        top = sorted(self.hosts.items(), key=lambda kv: (-kv[1]["mal"], -kv[1]["flows"]))[:5]
        if not top: return lbl(self.host_box, "No hosts observed yet.", 12, color=MUTED).pack(pady=20)
        for ip, s in top:
            risk = min(1.0, s["mal"] / 5); col = GREEN if risk < .25 else AMBER if risk < .6 else RED
            f = ctk.CTkFrame(self.host_box, fg_color="transparent"); f.pack(fill="x", pady=4)
            lbl(f, ip, 12, True, width=130, anchor="w").pack(side="left")
            pb = ctk.CTkProgressBar(f, height=7, progress_color=col, fg_color=BORDER); pb.set(max(risk, 0.03)); pb.pack(side="left", fill="x", expand=True, padx=10)
            lbl(f, f"{s['mal']} mal / {s['flows']}", 11, color=MUTED, width=90, anchor="e").pack(side="right")

    # ───── v6: attack trigger, autosave, insights ─────
    def _simulate_attack(self):
        """F9 cycles exfiltration -> brute-force -> flood on each press, so one key demonstrates all three."""
        if self.engine and self.engine.demo and self.running:
            kind = self.engine.ATTACK_CYCLE[getattr(self, "_demo_cycle", 0) % 3]
            self._demo_cycle = getattr(self, "_demo_cycle", 0) + 1
            self.engine.force_attack = kind
            label = {"MALICIOUS": "data-exfiltration", "BRUTEFORCE": "brute-force login", "FLOOD": "traffic-flood"}[kind]
            self.banner_lbl.configure(text=f"⚡  Simulated {label} burst started — watch the detector react…")
            self.banner.grid(); self.after(4000, self.banner.grid_remove)

    def _autosave(self):
        if not self.flows: return
        try:
            d = os.path.join(APP_DIR, "logs"); os.makedirs(d, exist_ok=True)
            tag = "demo_" if self.flows[0]["demo"] else ""
            path = os.path.join(d, datetime.now().strftime(f"ThreatFlow_{tag}%Y%m%d_%H%M%S.csv"))
            keys = ["time", "src", "sport", "dst", "proto", "port", "count", "duration", "h_size", "h_iat", "conn_rate", "label", "conf", "tau"]
            with open(path, "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore"); w.writeheader(); w.writerows(self.flows)
            self.sensor_lbl.configure(text="● Idle · session log saved", text_color=MUTED)
        except Exception:
            pass

    def _build_insights(self, p):
        p.grid_columnconfigure((0, 1), weight=1, uniform="i"); p.grid_rowconfigure((1, 2), weight=1, uniform="r"); p.grid_rowconfigure(3, weight=0)
        t = ctk.CTkFrame(p, fg_color="transparent"); t.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 14))
        lbl(t, "Model Insights", 28, True).pack(anchor="w")
        lbl(t, "What the Random Forest sees and how it performs (live ground truth in Demo mode).", 12, color=MUTED).pack(anchor="w")
        sc = card(p); sc.grid(row=1, column=0, sticky="nsew", padx=(0, 8), pady=(0, 14))
        lbl(sc, "Entropy space  (size vs IAT)", 15, True).pack(anchor="w", padx=18, pady=(14, 0))
        self.scatter = tk.Canvas(sc, bg=CARD, highlightthickness=0); self.scatter.pack(fill="both", expand=True, padx=14, pady=(6, 12))
        self.scatter.bind("<Configure>", lambda e: self._draw_scatter())
        fc = card(p); fc.grid(row=1, column=1, sticky="nsew", padx=(8, 0), pady=(0, 14))
        lbl(fc, "Feature importance", 15, True).pack(anchor="w", padx=18, pady=(14, 8))
        imps = getattr(self.model, "feature_importances_", None)
        if imps is None: lbl(fc, "Load model.pkl to see feature importance.", 12, color=MUTED).pack(pady=20)
        else:
            mx = max(imps) or 1
            for n, v in sorted(zip(FEATURE_NAMES, imps), key=lambda x: -x[1]):
                f = ctk.CTkFrame(fc, fg_color="transparent"); f.pack(fill="x", padx=18, pady=7)
                lbl(f, n, 12, width=100, anchor="w").pack(side="left")
                pb = ctk.CTkProgressBar(f, height=10, progress_color=ACCENT, fg_color=BORDER); pb.set(v / mx); pb.pack(side="left", fill="x", expand=True, padx=10)
                lbl(f, f"{v:.0%}", 12, True, width=44, anchor="e").pack(side="right")
        mc = card(p); mc.grid(row=2, column=0, sticky="nsew", padx=(0, 8))
        lbl(mc, "Confusion matrix · live (Demo ground truth)", 15, True).pack(anchor="w", padx=18, pady=(14, 8))
        g = ctk.CTkFrame(mc, fg_color="transparent"); g.pack(padx=18, pady=4, anchor="w")
        self.cm_cells = {}
        for j, h in enumerate(("", "Pred. attack", "Pred. benign")): lbl(g, h, 11, color=MUTED).grid(row=0, column=j, padx=6, pady=2)
        for i, (rn, act) in enumerate((("Actual attack", True), ("Actual normal", False)), 1):
            lbl(g, rn, 11, color=MUTED).grid(row=i, column=0, padx=6, sticky="w")
            for j, pr in enumerate((True, False), 1):
                c = lbl(g, "0", 20, True, TEXT, width=130, height=46, fg_color="#0B3326" if act == pr else "#3A0F1E", corner_radius=10)
                c.grid(row=i, column=j, padx=6, pady=4); self.cm_cells[(act, pr)] = c
        self.metric_lbl = lbl(mc, "Start Demo mode to compute Accuracy / Precision / Recall / F1", 13, True, ACCENT); self.metric_lbl.pack(anchor="w", padx=18, pady=(10, 14))
        pc = card(p); pc.grid(row=2, column=1, sticky="nsew", padx=(8, 0))
        lbl(pc, "Protocol mix", 15, True).pack(anchor="w", padx=18, pady=(14, 4))
        self.proto_box = ctk.CTkFrame(pc, fg_color="transparent"); self.proto_box.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        cb = card(p); cb.grid(row=3, column=0, columnspan=2, sticky="nsew", pady=(14, 0))
        lbl(cb, "Detected class breakdown (this session, live or Demo)", 15, True).pack(anchor="w", padx=18, pady=(14, 4))
        self.class_box = ctk.CTkFrame(cb, fg_color="transparent"); self.class_box.pack(fill="x", padx=18, pady=(0, 14))

    def _draw_scatter(self):
        c = self.scatter; c.delete("all"); w, h = c.winfo_width(), c.winfo_height()
        if w < 100 or h < 80: return
        pl, pb, pt, pr = 40, 30, 10, 14
        X = lambda v: pl + (w - pl - pr) * min(v, 9) / 9
        Y = lambda v: pt + (h - pt - pb) * (1 - min(v, 9) / 9)
        for g in (0, 3, 6, 9):
            c.create_line(pl, Y(g), w - pr, Y(g), fill=BORDER); c.create_line(X(g), pt, X(g), h - pb, fill=BORDER)
            c.create_text(pl - 8, Y(g), text=str(g), fill=MUTED, font=("Segoe UI", 9), anchor="e"); c.create_text(X(g), h - pb + 12, text=str(g), fill=MUTED, font=("Segoe UI", 9))
        c.create_text(w / 2, h - 4, text="packet-size entropy →", fill=MUTED, font=("Segoe UI", 9)); c.create_text(12, h / 2, text="IAT", fill=MUTED, font=("Segoe UI", 9))
        tau = self.stats[2]
        if tau > 0: c.create_line(X(tau), pt, X(tau), h - pb, fill=AMBER, dash=(6, 4)); c.create_text(X(tau) + 4, pt + 8, text="τ", fill=AMBER, anchor="w", font=("Segoe UI", 10, "bold"))
        pts = self.flows[-400:]
        dot_colors = {"BENIGN": ACCENT, "MALICIOUS": RED, "BRUTEFORCE": AMBER, "FLOOD": BLUE}
        for r in pts:
            x, y = X(r["h_size"]), Y(r["h_iat"])
            c.create_oval(x - 3, y - 3, x + 3, y + 3, fill=dot_colors.get(r["label"], ACCENT), outline="")
        if not pts: c.create_text(w / 2, h / 2, text="No flows yet", fill=MUTED, font=("Segoe UI", 12))

    def _draw_insights(self):
        self._draw_scatter()
        keys = ((True, True), (True, False), (False, True), (False, False))
        tp, fn, fp, tn = (self.cm[k] for k in keys)
        for k, v in zip(keys, (tp, fn, fp, tn)): self.cm_cells[k].configure(text=str(v))
        n = tp + fn + fp + tn
        if n:
            pre = tp / (tp + fp) if tp + fp else 0.0; rec = tp / (tp + fn) if tp + fn else 0.0
            f1 = 2 * pre * rec / (pre + rec) if pre + rec else 0.0
            self.metric_lbl.configure(text=f"Accuracy {(tp + tn) / n:.1%}   Precision {pre:.1%}   Recall {rec:.1%}   F1 {f1:.1%}")
        for ch in self.proto_box.winfo_children(): ch.destroy()
        tot = sum(self.protos.values())
        if not tot: lbl(self.proto_box, "No traffic yet.", 12, color=MUTED).pack(pady=20)
        else:
            for pr, cnt in self.protos.most_common(4):
                f = ctk.CTkFrame(self.proto_box, fg_color="transparent"); f.pack(fill="x", pady=6)
                lbl(f, pr, 12, True, width=60, anchor="w").pack(side="left")
                pb = ctk.CTkProgressBar(f, height=10, progress_color=BLUE, fg_color=BORDER); pb.set(cnt / tot); pb.pack(side="left", fill="x", expand=True, padx=10)
                lbl(f, f"{cnt:,}", 12, color=MUTED, width=60, anchor="e").pack(side="right")
        for ch in self.class_box.winfo_children(): ch.destroy()
        ctot = sum(self.class_counts.values())
        dot_colors = {"MALICIOUS": RED, "BRUTEFORCE": AMBER, "FLOOD": BLUE}
        if not ctot: lbl(self.class_box, "No non-benign flows detected yet.", 12, color=MUTED).pack(pady=8)
        else:
            for name, cnt in self.class_counts.most_common():
                f = ctk.CTkFrame(self.class_box, fg_color="transparent"); f.pack(fill="x", pady=5)
                lbl(f, name, 12, True, width=110, anchor="w").pack(side="left")
                pb = ctk.CTkProgressBar(f, height=10, progress_color=dot_colors.get(name, ACCENT), fg_color=BORDER)
                pb.set(cnt / ctot); pb.pack(side="left", fill="x", expand=True, padx=10)
                lbl(f, f"{cnt:,}", 12, color=MUTED, width=60, anchor="e").pack(side="right")

    # ───── loops ─────
    def _ui_loop(self):
        if self._dirty:
            self._dirty = False; self._draw_chart(); self._draw_gauge()
            total = self.ben + self.mal
            self.flow_count_lbl.configure(text=f"{total} flows · {self.ben} benign · {self.mal} malicious")
            mu, sg, tau, n = self.stats
            self.tau_lbl.configure(text=f"μ {mu:.2f} · σ {sg:.2f} · τ {tau:.2f}" if n >= Detector.WARMUP else f"baseline warming up {n}/{Detector.WARMUP}")
            self.tau_set_lbl.configure(text=f"μ = {mu:.2f}   σ = {sg:.2f}   τ = {tau:.2f}")
        self.after(250, self._ui_loop)

    def _tick(self):
        self.clock_lbl.configure(text=datetime.now().strftime("%H:%M:%S"))
        self.dot_lbl.configure(text_color=self.sensor_lbl.cget("text_color"))
        total = self.ben + self.mal
        cpu, ram = psutil.cpu_percent(), psutil.virtual_memory().percent
        d_f, d_m = total - self._last[0], self.mal - self._last[1]; self._last = (total, self.mal)
        for k, v in (("flows", d_f), ("anom", d_m), ("cpu", cpu), ("ram", ram)): self.spark[k].append(v)
        vals = {"flows": (f"{total:,}", f"{d_f}/s now"), "anom": (str(self.mal), "last second: " + str(d_m)),
                "cpu": (f"{cpu:.0f}%", "psutil"), "ram": (f"{ram:.0f}%", "system memory")}
        for k, (v, sub, cv, col) in self.stat.items():
            v.configure(text=vals[k][0], text_color=RED if k == "anom" and self.mal else TEXT); sub.configure(text=vals[k][1])
            self._draw_spark(cv, self.spark[k], col)
        if self.running and self.start_time:
            e = int(time.time() - self.start_time); self.uptime_lbl.configure(text=f"{e // 3600:02d}:{e % 3600 // 60:02d}:{e % 60:02d}", text_color=TEXT)
        else: self.uptime_lbl.configure(text_color=MUTED)
        self.threat = max(0.0, self.threat - 0.5)
        self.prof["Interface"].configure(text="Demo (synthetic)" if self.demo_var.get() else self._iface_label().split("—")[-1].strip()[:18])
        self.prof["Baseline"].configure(text=f"{self.stats[3]}/{Detector.WINDOW} flows")
        self._draw_gauge()
        if int(time.time()) % 2 == 0: self._draw_hosts()
        if self.cur_page == "Insights": self._draw_insights()
        self.after(1000, self._tick)

    def _close(self):
        if self.engine: self.engine.running = False
        self.destroy()

if __name__ == "__main__":
    ThreatFlowApp().mainloop()
