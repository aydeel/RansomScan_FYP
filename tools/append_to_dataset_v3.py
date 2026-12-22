"""
append_to_dataset_v3.py - REBUILD dataset_multiclass.csv from scratch (20 Dec 2026)

Classes : BENIGN, MALICIOUS (exfiltration), BRUTEFORCE, FLOOD
Features: packet_count, flow_duration, h_packet_size, h_iat, conn_rate  (same order as app11.py)

Changes from v2:
  * The dataset is rebuilt from the lists below on every run. v2 appended to the existing file, so
    running it twice doubled every row.
  * Adds the CICIDS2017 flows extracted with pcap_extract.py (already labelled by attacker/victim/time).
  * Caps each class per source (CAP rows, random but repeatable), so 173,000 CIC flood rows cannot
    drown out a few hundred lab exfiltration rows.
  * Drops exact duplicate rows from lab logs. Logs recorded with app6-app10 repeat every unfinished
    benign flow every 2 s; re-record lab sessions with app11.py, which writes each flow once.
  * Writes a 'source' column so every row can be traced back to its file.

Labelling (state this in Chapter 3):
  - Lab sessions: by attack schedule. Flows between the two listed IPs that were scored inside the
    listed time window (local time, as written by the app) get the class; everything else is BENIGN.
  - CICIDS2017: by the dataset's documented attacker/victim and attack window (pcap_extract.py).

Run:  python append_to_dataset_v3.py
"""
import os
import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # repository root
LOGS = os.path.join(BASE_DIR, "logs")
DATASET = os.path.join(BASE_DIR, "data", "dataset_multiclass.csv")
CAP = 3000            # max rows per class per source file
SEED = 42

# Lab flows need at least this many packets inside the attack window to take the attack label.
# Exfiltration is a sustained transfer; brute-force / flood attempts are short on their own.
MIN_PACKETS = {"MALICIOUS": 20, "BRUTEFORCE": 1, "FLOOD": 1}

# ── Lab sessions (session CSVs autosaved by the app in logs\) ──
# (file, CLASS or None for a benign-only session, ip_a, ip_b, start HH:MM:SS, end HH:MM:SS)
LAB_RUNS = [
    # (file, CLASS or None for benign-only, ip_a, ip_b, start HH:MM:SS, end HH:MM:SS)
    ("attackB1.csv",        "MALICIOUS",  "192.168.121.132", "192.168.121.1",   "01:30:42", "01:33:05"),  # old exfil (7 Dec)
    ("benign_browsing1.csv", None, None, None, None, None),                                                # app11 20 Dec 17:17
    ("benign_browsing2.csv", None, None, None, None, None),                                                # app11 20 Dec 17:29
    ("attackA1.csv",        "MALICIOUS",  "192.168.121.1",   "192.168.121.132", "17:38:30", "17:41:25"),  # blast x3 (20 Dec)
    ("bruteforce1.csv",     "BRUTEFORCE", "192.168.121.132", "192.168.121.130", "13:16:25", "13:17:20"),  # SSH x40 (21 Dec)
    ("bruteforce2.csv",     "BRUTEFORCE", "192.168.121.132", "192.168.121.130", "01:14:45", "01:15:08"),  # SSH x40 (22 Dec)
    ("bruteforce3.csv",     "BRUTEFORCE", "192.168.121.132", "192.168.121.130", "01:15:48", "01:16:08"),  # SSH x40 (22 Dec)
    ("flood1.csv",          "FLOOD",      "192.168.121.132", "192.168.121.130", "13:26:55", "13:27:25"),  # HTTP flood (21 Dec)
    ("flood2.csv",          "FLOOD",      "192.168.121.132", "192.168.121.130", "13:29:10", "13:29:35"),  # HTTP flood (21 Dec)
    ("WifiA.csv",           "MALICIOUS",  "192.168.68.112",  "192.168.68.114",  "15:11:00", "15:11:14"),  # laptop->phone exfil (21 Dec)
    ("WifiB.csv",           "MALICIOUS",  "192.168.68.112",  "192.168.68.114",  "15:08:58", "15:09:32"),  # phone->laptop exfil (21 Dec)
]

# ── Public dataset flows from pcap_extract.py (labels already set) ──
# (file, attack class, list of attack windows in UTC HH:MM:SS - attack rows outside them are dropped)
CIC_FILES = [
    ("cic_bruteforce.csv", "BRUTEFORCE", [("12:10:00", "13:30:00"), ("17:00:00", "18:20:00")]),   # Tue FTP / SSH-Patator
    ("cic_ddos.csv",       "FLOOD",      [("18:56:00", "19:17:00")]),                              # Fri DDoS LOIT
]

RENAME = {"count": "packet_count", "duration": "flow_duration", "h_size": "h_packet_size"}
COLS = ["packet_count", "flow_duration", "h_packet_size", "h_iat", "conn_rate", "label", "source"]


def cap(df, name):
    parts = []
    for lab, g in df.groupby("label"):
        if len(g) > CAP: print(f"   {name}: {lab} capped {len(g):,} -> {CAP:,}")
        parts.append(g.sample(min(len(g), CAP), random_state=SEED))
    return pd.concat(parts) if parts else df


parts = []
for name, cls, a, b, t0, t1 in LAB_RUNS:
    path = os.path.join(LOGS, name)
    if not os.path.exists(path): path = os.path.join(BASE_DIR, name)      # attackB1.csv sits in the main folder
    if not os.path.exists(path):
        print(f"SKIP {name}: not found"); continue
    d = pd.read_csv(path)
    if "conn_rate" not in d.columns: d["conn_rate"] = 0.0                 # logs from before app7
    # a flow re-scored by app6-app10 repeats with the same features but a later time -> keep the first
    before = len(d)
    d = d.drop_duplicates(subset=[c for c in ("src", "sport", "dst", "port", "count", "duration", "h_size", "h_iat") if c in d.columns])
    dup = before - len(d)
    if cls is None:
        d["label"] = "BENIGN"
    else:
        t = d["time"].astype(str)
        pair = ((d.src == a) & (d.dst == b)) | ((d.src == b) & (d.dst == a))
        atk = pair & (t >= t0) & (t <= t1) & (d["count"] >= MIN_PACKETS.get(cls, 1))
        d["label"] = atk.map({True: cls, False: "BENIGN"})
    d["source"] = "lab:" + name
    counts = d["label"].value_counts().to_dict()
    print(f"{name}: {counts}" + (f"  ({dup:,} duplicate rows dropped)" if dup else ""))
    if cls is not None and counts.get(cls, 0) == 0:
        print(f"   WARNING: no {cls} rows - check the IPs and the time window")
    parts.append(cap(d.rename(columns=RENAME), name)[COLS])

for name, cls, windows in CIC_FILES:
    path = os.path.join(LOGS, name)
    if not os.path.exists(path):
        print(f"SKIP {name}: not found"); continue
    d = pd.read_csv(path)
    inside = pd.Series(False, index=d.index)
    for w0, w1 in windows: inside |= d["time"].astype(str).between(w0, w1)
    stray = (d.label == cls) & ~inside
    d = d[~stray]
    d["source"] = "cic:" + name
    print(f"{name}: {d['label'].value_counts().to_dict()}" + (f"  ({stray.sum()} attack rows outside the window dropped)" if stray.sum() else ""))
    parts.append(cap(d.rename(columns=RENAME), name)[COLS])

out = pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(columns=COLS)
out.to_csv(DATASET, index=False)
print(f"\n{DATASET} rebuilt: {len(out):,} rows")
print(out.groupby(["label", "source"]).size().to_string())
print("\nPer class:\n" + out["label"].value_counts().to_string())
