"""
pcap_extract.py - offline .pcap/.pcapng -> RansomScan flow rows (multi-class CSV)
Version 3.1 (20 Dec 2026) - flow rules and conn_rate shared with app11.py

Turns a capture (e.g. a trimmed CICIDS2017 day) into the same 5 features app10 computes live:
    packet count, flow duration, packet-size entropy, IAT entropy, connection rate

WHAT CHANGED FROM THE PREVIOUS VERSION (and why)
  1. Each flow is written ONCE. The old loop re-scored every benign flow of 5-100 packets at every
     2-second check, for as long as the capture lasted, so one benign session became hundreds of
     identical rows. Now a flow is written when it ends:
        - no packet for FLOW_IDLE seconds, or
        - a FIN/RST was seen and FIN_GRACE seconds have passed, or
        - at a 2 s check it holds more than MAX_SEGMENT packets (written as one segment, then the
          same flow carries on as a new segment - this keeps long transfers comparable with the
          >100-packet rule app6-app10 used, and keeps early warning possible for live use).
  2. When a flow is written no longer depends on its label. The old version wrote attack flows at
     the first check after they reached 5 packets but let benign flows keep growing, so attack and
     benign rows were cut differently - the model could learn that difference instead of the traffic.
  3. Flows are checked on a 0.5 s clock of capture time, like app11's live timer, so a flow ends at
     the same moment offline as it would live (the old loop only checked when another packet arrived).
  4. conn_rate is measured at the flow's own last packet, not at whatever moment the flow happened
     to be written out. It counts CONNECTIONS (not one-way flows) between the same client and
     server on the same service port in the 10 s before that packet. The server side is the end
     with the lower port, so a reply flow (server -> client's random port) gets the same rate as
     the request flow. Before, every reply flow scored 1 because each went to a different port.
     Minimum 1 (the flow's own connection), so a long single session does not drop to 0.
  5. Optional time window (--start/--end, UTC) for labelling, plus extra columns (ts, sport) so rows
     can be checked against the capture. Reads pcap AND pcapng.
  6. Uses dpkt if installed (much faster: pip install dpkt); falls back to scapy.

LABELLING (state this in Chapter 3): a flow gets --label when it is between --attacker and --victim
(and, if given, starts inside --start..--end UTC). Every other flow in the file is BENIGN.

Usage (venv active):
  python pcap_extract.py bruteforce3_trimmed.pcap --label BRUTEFORCE --attacker 172.16.0.1 --victim 192.168.10.50 --out logs/cic_bruteforce.csv
  python pcap_extract.py ddos_trimmed.pcap --label FLOOD --attacker 172.16.0.1 --victim 192.168.10.50 --start 18:50 --end 19:20 --out logs/cic_ddos.csv
"""
import argparse, csv, math, os, socket, sys, time
from collections import Counter, deque

# ── same constants as app10.py ──
IAT_BIN_SIZE, SIZE_BIN_SIZE = 0.001, 10
CHECK_INTERVAL, MIN_PACKETS = 2.0, 5
CONN_WINDOW = 10.0
# ── flow-ending rules (app11 will use the same values) ──
FLOW_IDLE = 3.0       # s without a packet -> flow ended
FIN_GRACE = 1.0       # s after FIN/RST before the flow is written (lets the last ACK arrive)
MAX_SEGMENT = 100     # at a check, a flow with more packets than this is written as a segment
CHECK_TICK = 0.5      # flows are checked every 0.5 s of capture time (app11 uses a 0.5 s timer)

FIELDS = ["time", "ts", "src", "sport", "dst", "proto", "port", "count", "duration",
          "h_size", "h_iat", "conn_rate", "label"]
PROTO = {6: "TCP", 17: "UDP", 1: "ICMP"}


def shannon_entropy(values):
    if not values: return 0.0
    n = len(values)
    return max(0.0, round(-sum((c / n) * math.log2(c / n) for c in Counter(values).values()), 4))


def discretize(values, bin_size):
    return [round(v / bin_size) for v in values] if values and bin_size > 0 else values


# ───────────────────────── packet readers ─────────────────────────
# Each yields (timestamp, frame_length, src, dst, proto, sport, dport, fin_or_rst)
def _read_dpkt(path):
    import dpkt
    f = open(path, "rb")
    magic = f.read(4); f.seek(0)
    reader = dpkt.pcapng.Reader(f) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(f)
    dl = reader.datalink()
    for ts, buf in reader:
        try:
            if dl == 1:                     # Ethernet (VLAN tags handled by dpkt)
                ip = dpkt.ethernet.Ethernet(buf).data
            elif dl in (12, 101):           # raw IP
                ip = dpkt.ip.IP(buf)
            elif dl == 113:                 # Linux cooked
                ip = dpkt.sll.SLL(buf).data
            else:
                continue
        except Exception:
            continue
        if not isinstance(ip, dpkt.ip.IP): continue
        l4, sport, dport, fin = ip.data, 0, 0, False
        if isinstance(l4, dpkt.tcp.TCP):
            sport, dport, fin = l4.sport, l4.dport, bool(l4.flags & 0x05)   # FIN=0x01, RST=0x04
        elif isinstance(l4, dpkt.udp.UDP):
            sport, dport = l4.sport, l4.dport
        yield (float(ts), len(buf), socket.inet_ntoa(ip.src), socket.inet_ntoa(ip.dst), ip.p, sport, dport, fin)
    f.close()


def _read_scapy(path):
    from scapy.all import PcapReader, IP, TCP, UDP
    for pkt in PcapReader(path):
        if IP not in pkt: continue
        ip, sport, dport, fin = pkt[IP], 0, 0, False
        if TCP in pkt:
            t = pkt[TCP]; sport, dport, fin = t.sport, t.dport, bool(int(t.flags) & 0x05)
        elif UDP in pkt:
            sport, dport = pkt[UDP].sport, pkt[UDP].dport
        yield (float(pkt.time), len(pkt), ip.src, ip.dst, ip.proto, sport, dport, fin)


def read_packets(path):
    try:
        import dpkt  # noqa: F401
        print("reader: dpkt (fast)")
        return _read_dpkt(path)
    except ImportError:
        print("reader: scapy (slower - 'pip install dpkt' to speed this up)")
        return _read_scapy(path)


# ───────────────────────── extraction ─────────────────────────
def hhmm_to_utc_seconds(s):
    """'18:50' or '18:50:30' -> seconds since UTC midnight."""
    parts = [int(p) for p in s.split(":")] + [0, 0]
    return parts[0] * 3600 + parts[1] * 60 + parts[2]


def conn_key(src, dst, sport, dport):
    """(client, server, service_port) for a connection, the same for both directions.
    The server is the end with the lower port (21, 22, 80, 443, 9999 vs an ephemeral 49152+)."""
    if dport < sport: return (src, dst, dport)
    if sport < dport: return (dst, src, sport)
    return (min(src, dst), max(src, dst), dport)


def extract(path, label, attacker=None, victim=None, start=None, end=None, progress_every=200000):
    flows = {}                 # key -> {"pk": [(t, size)], "fin_at": float|None, "last": float}
    starts = {}                # conn_key -> deque of connection start times
    rows, stats = [], Counter()
    last_check = now = None
    win = (hhmm_to_utc_seconds(start), hhmm_to_utc_seconds(end)) if start and end else None

    def is_attack(src, dst, t0):
        if not attacker: return True
        if attacker not in (src, dst): return False
        if victim and victim not in (src, dst): return False
        if win:
            sod = t0 % 86400
            if not (win[0] <= sod <= win[1]): return False
        return True

    def conn_rate(src, dst, sport, dport, at):
        dq = starts.get(conn_key(src, dst, sport, dport))
        n = sum(1 for t in dq if at - CONN_WINDOW < t <= at) if dq else 0
        return float(max(1, n))           # a flow is always at least its own connection

    def write(key, pk):
        if len(pk) < MIN_PACKETS:
            stats["dropped_short"] += 1
            return
        pk.sort(key=lambda x: x[0])
        ts = [p[0] for p in pk]
        iats = [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]
        src, dst, sport, dport, proto = key
        lab = label if is_attack(src, dst, ts[0]) else "BENIGN"
        rows.append(dict(
            time=time.strftime("%H:%M:%S", time.gmtime(ts[0])), ts=round(ts[0], 6),
            src=src, sport=sport, dst=dst, proto=PROTO.get(proto, str(proto)), port=dport,
            count=len(pk), duration=ts[-1] - ts[0],
            h_size=shannon_entropy(discretize([p[1] for p in pk], SIZE_BIN_SIZE)),
            h_iat=shannon_entropy(discretize(iats, IAT_BIN_SIZE)),
            conn_rate=conn_rate(src, dst, sport, dport, ts[-1]), label=lab))

    def check(at):
        for k in list(flows):
            f = flows[k]
            ended = (at - f["last"] > FLOW_IDLE) or (f["fin_at"] is not None and at - f["fin_at"] > FIN_GRACE)
            if ended:
                if f["pk"]: write(k, f["pk"])
                del flows[k]
            elif len(f["pk"]) > MAX_SEGMENT:
                write(k, f["pk"]); f["pk"] = []           # same flow continues as a new segment
                stats["segments"] += 1
        keep = CONN_WINDOW + FLOW_IDLE + CHECK_INTERVAL + 1
        for k in list(starts):
            dq = starts[k]
            while dq and at - dq[0] > keep: dq.popleft()
            if not dq: del starts[k]

    n = 0
    for t, size, src, dst, proto, sport, dport, fin in read_packets(path):
        n += 1
        if progress_every and n % progress_every == 0:
            print(f"  ... {n:,} packets, {len(flows):,} open flows, {len(rows):,} rows", flush=True)
        if dst.startswith(("224.", "239.")) or dst.endswith(".255"): continue
        if last_check is None: last_check = t
        while t - last_check > CHECK_TICK:                 # run the timer ticks that fall before this packet
            last_check += CHECK_TICK
            check(last_check)
            if not flows and t - last_check > CHECK_TICK:  # nothing open: skip an idle gap in one step
                last_check = t - (t - last_check) % CHECK_TICK
        now = t
        key = (src, dst, sport, dport, proto)
        f = flows.get(key)
        if f is None:
            f = flows[key] = {"pk": [], "fin_at": None, "last": t}
            if (dst, src, dport, sport, proto) not in flows:     # first direction seen = new connection
                starts.setdefault(conn_key(src, dst, sport, dport), deque()).append(t)
        f["pk"].append((t, size)); f["last"] = t
        if fin and f["fin_at"] is None: f["fin_at"] = t
    for k, f in list(flows.items()):                   # end of file: write what is left
        if f["pk"]: write(k, f["pk"])
    stats["packets"] = n
    return rows, stats


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("--label", required=True, choices=["BENIGN", "MALICIOUS", "BRUTEFORCE", "FLOOD"])
    ap.add_argument("--attacker", help="IP of the attacker as it appears in the capture")
    ap.add_argument("--victim", help="IP of the victim as it appears in the capture")
    ap.add_argument("--start", help="UTC HH:MM[:SS] - attack flows must start at/after this (optional)")
    ap.add_argument("--end", help="UTC HH:MM[:SS] - attack flows must start at/before this (optional)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    if bool(a.start) != bool(a.end): sys.exit("give both --start and --end, or neither")

    t0 = time.time()
    rows, stats = extract(a.pcap, a.label, a.attacker, a.victim, a.start, a.end)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS); w.writeheader(); w.writerows(rows)

    by_label = Counter(r["label"] for r in rows)
    print(f"\n{a.out}: {len(rows):,} flows from {stats['packets']:,} packets in {time.time() - t0:.1f}s")
    for lab, c in by_label.most_common(): print(f"  {lab:<11}{c:>8,}")
    print(f"  (short flows under {MIN_PACKETS} packets skipped: {stats['dropped_short']:,}; "
          f"long flows split into {MAX_SEGMENT}-packet segments: {stats['segments']:,})")
    for lab in by_label:
        sub = [r for r in rows if r["label"] == lab]
        med = lambda k: sorted(r[k] for r in sub)[len(sub) // 2]
        ports = Counter(r["port"] for r in sub).most_common(3)
        print(f"  {lab}: median count {med('count')}, h_size {med('h_size')}, h_iat {med('h_iat')}, "
              f"conn_rate {med('conn_rate')}; top dst ports {ports}")
    if a.attacker and by_label.get(a.label, 0) == 0:
        print(f"  WARNING: no {a.label} flows - check --attacker/--victim (and --start/--end, which are UTC)")


if __name__ == "__main__":
    main()

# ─────────────────────────────────────────────────────────────
# Merging into dataset_multiclass.csv: in append_to_dataset_v2.py, right before
# out.to_csv(DATASET, index=False), add one block per extracted CSV:
#
#   for f in [os.path.join(LOGS, "cic_bruteforce.csv"), os.path.join(LOGS, "cic_ddos.csv")]:
#       if os.path.exists(f):
#           extra = pd.read_csv(f).rename(columns=RENAME)[COLS]
#           out = pd.concat([out, extra], ignore_index=True)
# ─────────────────────────────────────────────────────────────
