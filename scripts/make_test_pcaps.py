"""
Génère 4 PCAP de test (Scapy) dans data/pcaps/samples/ : normal, beaconing, dns_tunneling, port_scan.
Ce sont des données SYNTHÉTIQUES de validation, pas du trafic réel.

Usage : python scripts/make_test_pcaps.py
"""
import random
import sys
from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, TCP, UDP, Raw, wrpcap

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from threat_hunting import config  # noqa: E402

CLIENT, RESOLVER, SCANNER_TARGET = "10.0.0.5", "10.0.0.2", "10.0.0.9"
WEB, C2 = "93.184.216.34", "45.33.32.156"          # IP publiques (adresses globales)
MAC = {"c": "02:00:00:00:00:01", "s": "02:00:00:00:00:02"}
T0 = 1_700_000_000.0


def eth(src_side):
    return Ether(src=MAC[src_side], dst=MAC["s" if src_side == "c" else "c"])


def stamp(pkts, t):
    for i, p in enumerate(pkts):
        p.time = t + i * 0.001
    return pkts


def tcp_session(sip, dip, sport, dport, t, up=80, down=300):
    """Session TCP complète (SYN..FIN) : Zeek la classe SF."""
    c, s = 1000, 5000
    def pkt(side, flags, seq, ack, load=b""):
        src, dst, sp, dp = (sip, dip, sport, dport) if side == "c" else (dip, sip, dport, sport)
        p = eth(side) / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack)
        return p / Raw(load) if load else p
    pk = [pkt("c", "S", c, 0), pkt("s", "SA", s, c + 1), pkt("c", "A", c + 1, s + 1),
          pkt("c", "PA", c + 1, s + 1, b"x" * up), pkt("s", "A", s + 1, c + 1 + up),
          pkt("s", "PA", s + 1, c + 1 + up, b"y" * down), pkt("c", "A", c + 1 + up, s + 1 + down),
          pkt("c", "FA", c + 1 + up, s + 1 + down), pkt("s", "FA", s + 1 + down, c + 2 + up),
          pkt("c", "A", c + 2 + up, s + 2 + down)]
    return stamp(pk, t)


def dns_exchange(qname, t, sport, qtype="A"):
    q = eth("c") / IP(src=CLIENT, dst=RESOLVER) / UDP(sport=sport, dport=53) / DNS(id=sport, rd=1, qd=DNSQR(qname=qname, qtype=qtype))
    ans = DNSRR(rrname=qname, type=qtype, rdata="ok" if qtype == "TXT" else "1.2.3.4")
    r = eth("s") / IP(src=RESOLVER, dst=CLIENT) / UDP(sport=53, dport=sport) / DNS(id=sport, qr=1, rd=1, ra=1, qd=DNSQR(qname=qname, qtype=qtype), an=ans)
    return stamp([q, r], t)


def normal(rnd):
    pk, t = [], T0
    for i in range(20):
        pk += dns_exchange(rnd.choice(["www.example.com", "mail.example.com", "api.example.com", "cdn.example.com"]), t, 40000 + i)
        t += rnd.uniform(3, 20)
    t = T0
    for i in range(15):
        t += rnd.uniform(20, 300)                    # intervalles irréguliers : pas de beaconing
        pk += tcp_session(CLIENT, WEB, 50000 + i, 443, t, up=rnd.randint(200, 900), down=rnd.randint(2000, 9000))
    return pk


def beaconing(rnd):
    pk = []
    for i in range(25):                              # toutes les 60 s (+/- 1 s)
        pk += tcp_session(CLIENT, C2, 51000 + i, 443, T0 + i * 60 + rnd.uniform(-1, 1))
    return pk


def dns_tunneling(rnd):
    pk = []
    for i in range(80):
        label = "".join(rnd.choices("0123456789abcdef", k=32))
        pk += dns_exchange(f"{label}.t.exfil-test.net", T0 + i * 0.3, 42000 + i, qtype="TXT")
    return pk


def port_scan(rnd):
    pk, t = [], T0
    for i, port in enumerate(range(20, 45)):         # 25 ports, tous refusés (REJ)
        sport = 52000 + i
        syn = eth("c") / IP(src=CLIENT, dst=SCANNER_TARGET) / TCP(sport=sport, dport=port, flags="S", seq=1000)
        rst = eth("s") / IP(src=SCANNER_TARGET, dst=CLIENT) / TCP(sport=port, dport=sport, flags="RA", seq=0, ack=1001)
        pk += stamp([syn, rst], t)
        t += 0.05
    return pk


if __name__ == "__main__":
    out = Path(config.PCAPS_DIR) / "samples"
    out.mkdir(parents=True, exist_ok=True)
    for name, fn in {"normal": normal, "beaconing": beaconing, "dns_tunneling": dns_tunneling, "port_scan": port_scan}.items():
        pkts = fn(random.Random(42))
        wrpcap(str(out / f"{name}.pcap"), pkts)
        print(f"{name}.pcap : {len(pkts)} paquets")
    print(f"Écrit dans {out}")