#!/usr/bin/env python3
"""Sniper v9.0: monitor-only eBPF ag izleyici.
TCP (giden/gelen) + UDP (giden/gelen, IPv4+IPv6) + DNS + TLS ClientHello (SNI/JA3/JA4) + ICMP
+ listen/UDP-bind + raw soket + exec onbellegi + baseline/beacon/IOC analizi.

Calistirmak icin:  sudo python3 sniper.py [secenekler]
Durdurmak icin:    Ctrl+C   |   Kurallari/IOC'yi yeniden yuklemek icin: kill -HUP <pid>
Gereken paketler (Debian/Ubuntu): python3-bpfcc bpfcc-tools linux-headers-$(uname -r)
Opsiyonel: python3-systemd (--journald), pip maxminddb (--geoip-*)

Formatlar (--format):
text | txt | log  -> outbound-dump.log / inbound-dump.log   (varsayilan)
json              -> outbound-dump.json / inbound-dump.json (JSON Lines)
csv               -> outbound-dump.csv  / inbound-dump.csv  (baslikli CSV)

Kayit turleri (event):
open      baglanti acildi (giden: connect denemesi, gelen: accept)
close     baglanti kapandi: sure, bayt, sonuc, reason, retrans + TCP sagligi (srtt_ms, snd_cwnd, mss)
snapshot  Sniper basladiginda zaten acik olan baglanti (yon tahminidir)
repeat    --dedupe ile bastirilan tekrarlarin ozeti
udp       giden UDP akisi (hiz sinirli)        udp (inbound) gelen UDP (IPv4+IPv6, pid yok)
dns       DNS sorgusu+yaniti (+ dns_suspect anomali bayraklari)
drop      gelen TCP tarafinda dusen/tamamlanmayan SYN'ler
listen    yeni TCP listen veya UDP bind denemesi (proto alani)
tls       (v9) TLS ClientHello: tls_sni, tls_ja3, tls_ja4, tls_ver, tls_alpn (paketten, kutuphane bagimsiz)
icmp      (v9) ICMP echo (hiz sinirli); icmp_suspect=large_payload|high_rate
tcp_event (v9) tcp_retransmit_skb / tcp_receive_reset (reason=retransmit|reset_received)
rawsock   (v9) raw/AF_PACKET/ping soketi olusturma
exec      (v9) --log-exec ile: surec baslatma (exe, cmdline, ppid)
new_peer  (v9) --baseline-file ile: ogrenme sonrasi ilk kez gorulen (surec, hedef, port)
beacon    (v9) duzenli aralikli baglanti (C2 yoklamasi sezgisi)

v9.0 Duzeltmeleri (v8'e gore):
* _dns_name: dongu icindeki hatali 'end' atamasi kaldirildi (v8'de DNS ayristirma bozuktu).
* do_listen: IPv4 adres tek bayttan okunuyordu; artik 4 bayt.
* udp_handle: dport zaten ntohs'luydu, sport anahtari hic dolmuyordu.
* do_udp_in: pid/uid None (root sanilip --ignore-root ile atilmiyor).
* Gelen UDP IPv6 (udpv6_queue_rcv_skb) eklendi.

Kural dosyasi (JSON, ilk eslesen kazanir; bir kuraldaki tum alanlar VE, listeler VEYA):
{
  "default": "log",
  "rules": [
    {"action": "ignore", "comm": ["chronyd"], "port": [123]},
    {"action": "alert",  "event": ["listen"], "port": ["1-1023"]},
    {"action": "ignore", "direction": "inbound", "event": ["drop"], "reason": ["no_listener"]}
  ]
}
Alanlar: action(log|ignore|alert) direction(out|in) uid comm exe user unit container host
proto(tcp|udp|icmp) service(service_guess) reason event ifname geo_cc ja4 (fnmatch desenleri)
port remote_port local_port (sayi veya "a-b") remote_cidr local_cidr.
"port" hizmet tarafidir (giden: uzak, gelen: yerel). host: dns_name | tls_sni | host_guess.
IOC eslesmesi kurallari ve --dedupe'u atlar (her zaman kaydedilir, alert=true).

Notlar:
* "outbound" open kayitlari baglanti DENEMESIDIR; sonucu close kaydindaki outcome gosterir.
* host_guess bir TAHMINDIR (sni uprobe > sni-pkt > dns-resp > dns > dns-ip).
* TLS: yalnizca ilk segmentteki ClientHello; kesilmisse sadece SNI (tls_partial). ECH/QUIC gorulmez.
* DNS-over-TCP/TLS/HTTPS, mDNS ve 53 disi portlar gorulmez.
* Komut satiri varsayilan olarak KAPALIDIR (parola icerebilir); --cmd ile acilir.
* Gelen UDP softirq baglaminda yakalanir: surec bilgisi yoktur.
"""
import os
import re
import sys
import errno
import pwd
import csv
import io
import json
import time
import signal
import socket
import fnmatch
import heapq
import struct
import ctypes as ct
import logging
import logging.handlers
import argparse
import ipaddress
import subprocess
import shutil
import hashlib
import math
import statistics
import threading
import queue
import urllib.request
import urllib.parse
import http.server
from collections import OrderedDict, deque, defaultdict
from datetime import datetime, timezone

VERSION = "9.0"
TESTING = bool(os.environ.get("SNIPER_TEST"))  # birim testleri: root/bcc gerektirmez

def warn(msg):
    print(f"sniper uyari: {msg}", file=sys.stderr, flush=True)

# ------------------------------------------------------------------ argumanlar
FORMAT_ALIASES = {"text": "text", "txt": "text", "log": "text", "json": "json", "csv": "csv"}
FILE_EXT = {"text": "log", "json": "json", "csv": "csv"}

parser = argparse.ArgumentParser(
    description="Sniper v8: eBPF ile TCP/UDP/DNS/Listen izleme (monitor-only)")
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
parser.add_argument("--log-dir", default="/var/log/sniper", help="Log dizini")
parser.add_argument("--format", choices=tuple(FORMAT_ALIASES), default="text", help="Log bicimi")
parser.add_argument("--cmd", action="store_true", help="Komut satirini kaydet")
parser.add_argument("--no-cmd", action="store_true", help="--cmd'yi gecersiz kilar")
parser.add_argument("--max-mb", type=int, default=50, help="Maksimum log boyutu (MB)")
parser.add_argument("--backups", type=int, default=5, help="Yedek sayisi")
parser.add_argument("--log-loopback", action="store_true", help="Loopback trafigini kaydet")
parser.add_argument("--ignore-private", action="store_true", help="Ozel IP'li gidenleri atla")
parser.add_argument("--ignore-private-inbound", action="store_true", help="Ozel IP'li gelenleri atla")
parser.add_argument("--ignore-root", action="store_true", help="Root trafigini atla")
parser.add_argument("--no-host", action="store_true", help="Alan adi tahminini kapat")
parser.add_argument("--no-lifecycle", action="store_true", help="TCP yasam dongusunu kapat")
parser.add_argument("--no-bytes", action="store_true", help="Bayt sayaclarini okuma")
parser.add_argument("--no-udp", action="store_true", help="UDP izlemeyi kapat")
parser.add_argument("--no-drops", action="store_true", help="SYN drop izlemeyi kapat")
parser.add_argument("--no-dns", action="store_true", help="DNS paket yakalamayi kapat")
parser.add_argument("--net-window", type=float, default=10.0, metavar="SN", help="Hiz siniri penceresi (sn)")
parser.add_argument("--net-burst", type=int, default=500, metavar="N", help="Hiz siniri patlamasi (sn/bas)")
parser.add_argument("--no-snapshot", action="store_true", help="Baslangic snapshotunu alma")
parser.add_argument("--no-enrich", action="store_true", help="Surec zenginlestirmeyi kapat")
parser.add_argument("--config", metavar="DOSYA", help="JSON kural dosyasi")
parser.add_argument("--ignore-comm", action="append", default=[], metavar="DESEN", help="Program adi filtresi")
parser.add_argument("--ignore-port", action="append", default=[], type=int, metavar="PORT", help="Port filtresi")
parser.add_argument("--dedupe", type=float, default=0.0, metavar="SN", help="Tekrar bastirma suresi")
parser.add_argument("--perf-pages", type=int, default=64, help="Perf tampon sayfasi")
parser.add_argument("--quiet", action="store_true", help="Canli ciktiyi kapat")
parser.add_argument("--show-cmd", action="store_true", help="Canli ciktiya cmd ekle")
parser.add_argument("--no-color", action="store_true", help="Renkleri kapat")
parser.add_argument("--no-banner", action="store_true", help="Banneri gizle")
parser.add_argument("--csv-delimiter", choices=(",", ";", "|", "tab"), default=",", help="CSV ayiraci")
parser.add_argument("--csv-bom", action="store_true", help="CSV BOM ekle")
parser.add_argument("--csv-excel-safe", action="store_true", help="Excel formul enjeksiyonunu onle")
# --- v9
g = parser.add_argument_group("v9: ek izleme")
g.add_argument("--no-exec", action="store_true", help="exec izlemeyi (kisa omurlu surec bilgisi) kapat")
g.add_argument("--log-exec", action="store_true", help="exec olaylarini da kaydet")
g.add_argument("--no-netns", action="store_true", help="netns kimligini okuma")
g.add_argument("--no-tcpev", action="store_true", help="TCP sagligi + retransmit/reset olaylarini kapat")
g.add_argument("--no-tls", action="store_true", help="TLS ClientHello (SNI/JA3/JA4) yakalamayi kapat")
g.add_argument("--tls-inbound", action="store_true", help="Gelen ClientHello'lari da kaydet")
g.add_argument("--tls-ports", default="443", metavar="P1,P2", help="TLS izlenecek portlar (en fazla 4, varsayilan 443)")
g.add_argument("--no-icmp", action="store_true", help="ICMP echo izlemeyi kapat")
g.add_argument("--no-rawsock", action="store_true", help="raw/AF_PACKET soket izlemeyi kapat")
g.add_argument("--no-binds", action="store_true", help="UDP bind izlemeyi kapat")
g = parser.add_argument_group("v9: analiz")
g.add_argument("--baseline-file", metavar="DOSYA", help="Baseline dosyasi: ogrenme sonrasi ilk kez gorulenler icin new_peer")
g.add_argument("--baseline-learn", type=float, default=7.0, metavar="GUN", help="Baseline ogrenme suresi (gun, varsayilan 7)")
g.add_argument("--no-beacon", action="store_true", help="Beaconing tespitini kapat")
g.add_argument("--beacon-min-events", type=int, default=8, metavar="N", help="Beacon icin asgari baglanti sayisi")
g.add_argument("--beacon-jitter", type=float, default=0.15, metavar="ORAN", help="Beacon icin azami sapma orani (MAD/medyan)")
g.add_argument("--no-dns-anomaly", action="store_true", help="DNS anomali sezgisini kapat")
g.add_argument("--dns-allow", action="append", default=[], metavar="ALANADI", help="DNS anomaliden muaf alan adi soneki; tekrarlanabilir")
g.add_argument("--ioc-file", metavar="DOSYA", help="IOC listesi (IP, CIDR, alan adi; satir basina bir)")
g.add_argument("--geoip-city", metavar="MMDB", help="MaxMind City/Country .mmdb (maxminddb gerekir)")
g.add_argument("--geoip-asn", metavar="MMDB", help="MaxMind ASN .mmdb (maxminddb gerekir)")
g = parser.add_argument_group("v9: cikti")
g.add_argument("--syslog", nargs="?", const="/dev/log", metavar="ADRES", help="syslog'a JSON gonder (/dev/log veya host:port)")
g.add_argument("--journald", action="store_true", help="journald'a yapisal alanlarla yaz (python3-systemd)")
g.add_argument("--webhook", metavar="URL", help="Alarmlari (alert/new_peer/beacon) JSON dizisi olarak POST et")
g.add_argument("--webhook-header", action="append", default=[], metavar="'Ad: deger'", help="Webhook basligi; tekrarlanabilir")
g.add_argument("--webhook-all", action="store_true", help="Webhook'a yalniz alarmlari degil tum kayitlari gonder")
g.add_argument("--metrics-addr", metavar="HOST:PORT", help="Prometheus /metrics (ornek 127.0.0.1:9109)")
g.add_argument("--external-rotate", action="store_true", help="Dahili donguyu kapat; logrotate ile dondur (dosya yeniden acilir)")

ARGS = parser.parse_args([] if TESTING else None)
ARGS.format = FORMAT_ALIASES[ARGS.format]

if ARGS.perf_pages < 1 or (ARGS.perf_pages & (ARGS.perf_pages - 1)):
    parser.error("--perf-pages 2'nin kuvveti olmali")
if ARGS.dedupe < 0:
    parser.error("--dedupe negatif olamaz")
if ARGS.net_window < 0:
    parser.error("--net-window negatif olamaz")
if ARGS.net_burst < 1:
    parser.error("--net-burst en az 1 olmali")
try:
    TLS_PORTS = [int(x) for x in ARGS.tls_ports.split(",") if x.strip()]
    if not 1 <= len(TLS_PORTS) <= 4 or any(not 1 <= p <= 65535 for p in TLS_PORTS):
        raise ValueError
except ValueError:
    parser.error("--tls-ports 1-4 adet port (1-65535) olmali, ornek 443,8443")
if ARGS.baseline_learn < 0:
    parser.error("--baseline-learn negatif olamaz")

ARGS.no_cmd = ARGS.no_cmd or not ARGS.cmd

BPF = None
if not TESTING:
    if os.geteuid() != 0:
        print("Sniper root olarak calistirilmalidir: sudo python3 sniper.py", file=sys.stderr)
        sys.exit(1)
    try:
        from bcc import BPF
    except Exception as e:
        print(f"BCC import hatasi: {e}\nKurulum: sudo apt install python3-bpfcc bpfcc-tools linux-headers-$(uname -r)", file=sys.stderr)
        sys.exit(1)

LOG_DIR = os.path.abspath(ARGS.log_dir)
IGNORE_LOOPBACK = not ARGS.log_loopback
IGNORE_PRIVATE_OUT = ARGS.ignore_private
IGNORE_PRIVATE_IN = ARGS.ignore_private_inbound
IGNORE_ROOT = ARGS.ignore_root
ENABLE_HOST_ENRICHMENT = not ARGS.no_host
ENRICH = not ARGS.no_enrich
HOSTNAME = socket.gethostname()
EXT = FILE_EXT[ARGS.format]
OUT_LOG = os.path.join(LOG_DIR, f"outbound-dump.{EXT}")
IN_LOG = os.path.join(LOG_DIR, f"inbound-dump.{EXT}")

os.umask(0o027)

b = None
LIFECYCLE_ON = False
BYTES_ON = False
UDP_ON = False
DROPS_ON = False
DNS_ON = False
LISTEN_ON = False
HEALTH_ON = False
EXEC_ON = False
PKT_SOCKS = []

HOST_CACHE = {}
HOST_TTL = 20
_HOST_GC_LAST = 0.0
_UID_CACHE = {}

# Guvenlik: Kontrol karakterleri + Unicode satir/paragraf ayiricilari
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_HOST_RE = re.compile(r"[A-Za-z0-9._:-]{2,253}")

def sanitize(value):
    if not value:
        return value
    return _CTRL_RE.sub(" ", value)

# ------------------------------------------------------------------ CSV sabitleri
CSV_DELIM = "\t" if ARGS.csv_delimiter == "tab" else ARGS.csv_delimiter
CSV_COLUMNS = [
    "ts", "hostname", "event", "direction", "uid", "user", "pid", "ppid", "comm",
    "exe", "unit", "container",
    "family", "local_ip", "local_port", "remote_ip", "remote_port",
    "host_guess", "host_guess_source",
    "duration_ms", "bytes_tx", "bytes_rx", "outcome", "count",
    "proto", "service_guess", "reason", "retrans",
    "dns_name", "dns_type", "dns_rcode", "dns_answers", "dns_ms", "dns_tc",
    "alert", "ioc", "dns_suspect", "tls_sni", "tls_ja3", "tls_ja4", "tls_ver", "tls_alpn", "tls_partial",
    "geo_cc", "asn", "asn_org", "netns", "ifname",
    "srtt_ms", "snd_cwnd", "mss", "bytes_retrans",
    "icmp_type", "icmp_id", "icmp_len", "icmp_suspect",
    "beacon_interval_s", "beacon_jitter", "sock_kind", "sock_proto",
]
if not ARGS.no_cmd:
    CSV_COLUMNS.append("cmdline")

def _csv_line(values):
    buf = io.StringIO()
    csv.writer(buf, delimiter=CSV_DELIM, quoting=csv.QUOTE_MINIMAL, lineterminator="").writerow(values)
    return buf.getvalue()

CSV_HEADER = _csv_line(CSV_COLUMNS)

def csv_cell(value):
    if value is None:
        return ""
    s = str(value)
    if "\n" in s or "\r" in s or "\t" in s:
        s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    if ARGS.csv_excel_safe and s[:1] in ("=", "+", "-", "@"):
        s = "'" + s
    return s

# ------------------------------------------------------------- log dosyalari
class CsvRotatingFileHandler(logging.handlers.RotatingFileHandler):
    def _open(self):
        stream = super()._open()
        try:
            if stream.tell() == 0:
                stream.write(("\ufeff" if ARGS.csv_bom else "") + CSV_HEADER + "\n")
                stream.flush()
        except Exception:
            pass
        return stream

class CsvWatchedFileHandler(logging.handlers.WatchedFileHandler):
    def _open(self):
        stream = super()._open()
        try:
            if stream.tell() == 0:
                stream.write(("\ufeff" if ARGS.csv_bom else "") + CSV_HEADER + "\n")
                stream.flush()
        except Exception:
            pass
        return stream

def make_logger(name, path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    kwargs = dict(maxBytes=max(ARGS.max_mb, 1) * 1024 * 1024,
                  backupCount=max(ARGS.backups, 0), encoding="utf-8")
    if ARGS.external_rotate:
        handler = (CsvWatchedFileHandler(path, encoding="utf-8") if ARGS.format == "csv"
                   else logging.handlers.WatchedFileHandler(path, encoding="utf-8"))
    elif ARGS.format == "csv":
        handler = CsvRotatingFileHandler(path, **kwargs)
    else:
        handler = logging.handlers.RotatingFileHandler(path, **kwargs)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    return logger

LOGGERS = {}

def local_time(ts_iso):
    try:
        return datetime.fromisoformat(ts_iso).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ts_iso

def human_bytes(n):
    if n is None:
        return "?"
    n = float(n)
    for unit in ("B", "K", "M", "G", "T"):
        if n < 1024 or unit == "T":
            return f"{int(n)}B" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024.0

def human_dur(ms):
    if ms is None:
        return "?"
    if ms < 1000:
        return f"{ms:.0f}ms"
    s = ms / 1000.0
    if s < 60:
        return f"{s:.1f}s"
    m, sec = divmod(int(s), 60)
    if m < 60:
        return f"{m}m{sec:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m"

def fmt_addr(ip, port, family):
    return f"[{ip}]:{port}" if family == "ipv6" else f"{ip}:{port}"

def _who(rec):
    if rec.get("pid") is None:
        return "-"
    return f'{rec["comm"]}[{rec["pid"]}] {rec["user"]}'

def _path_str(direction, rec):
    local = fmt_addr(rec["local_ip"], rec["local_port"], rec["family"])
    remote = fmt_addr(rec["remote_ip"], rec["remote_port"], rec["family"])
    return f"{local} -> {remote}" if direction == "outbound" else f"{remote} -> {local}"

def _tail(rec):
    s = ""
    if rec.get("ppid") is not None:
        s += f' ppid={rec["ppid"]}'
    if rec.get("exe"):
        s += f' exe={json.dumps(rec["exe"], ensure_ascii=False)}'
    if rec.get("unit"):
        s += f' unit={rec["unit"]}'
    if rec.get("container"):
        s += f' ctr={rec["container"]}'
    if not ARGS.no_cmd and rec.get("cmdline"):
        s += f' cmd={json.dumps(rec["cmdline"], ensure_ascii=False)}'
    return s

def format_record(direction, rec):
    out = dict(rec)
    out["direction"] = direction
    if ARGS.no_cmd:
        out.pop("cmdline", None)
    if ARGS.format == "json":
        return json.dumps(out, ensure_ascii=False, separators=(",", ":"))
    if ARGS.format == "csv":
        if isinstance(out.get("dns_answers"), list):
            out["dns_answers"] = " ".join(out["dns_answers"])
        for bk in ("dns_tc", "alert", "tls_partial"):
            if bk in out:
                out[bk] = int(bool(out[bk]))
        return _csv_line([csv_cell(out.get(col)) for col in CSV_COLUMNS])
    
    return format_text(direction, rec)

NOPATH_EVENTS = {"rawsock", "exec"}

def _extras(rec):
    s = ""
    if rec.get("alert"):
        s += " ALERT"
    if rec.get("ioc"):
        s += f' ioc={rec["ioc"]}'
    if rec.get("dns_suspect"):
        s += f' suspect={rec["dns_suspect"]}'
    if rec.get("icmp_suspect"):
        s += f' suspect={rec["icmp_suspect"]}'
    if rec.get("geo_cc") or rec.get("asn"):
        s += f' geo={rec.get("geo_cc", "?")}'
        if rec.get("asn"):
            s += f' AS{rec["asn"]}'
            if rec.get("asn_org"):
                s += f'({rec["asn_org"]})'
    if rec.get("ifname"):
        s += f' if={rec["ifname"]}'
    if rec.get("netns") and rec["netns"] != HOST_NETNS:
        s += f' netns={rec["netns"]}'
    return s

def format_text(direction, rec):
    evt = rec.get("event", "open")
    out_dir = direction == "outbound"
    heads = {"dns": "DNS" if out_dir else "DNS-IN", "drop": "IN-DROP",
             "udp": "OUT-UDP" if out_dir else "IN-UDP",
             "listen": "LISTEN-UDP" if rec.get("proto") == "udp" else "LISTEN",
             "tls": "TLS" if out_dir else "TLS-IN", "icmp": "ICMP" if out_dir else "ICMP-IN",
             "new_peer": "NEW-PEER", "beacon": "BEACON", "tcp_event": "TCP-EV",
             "rawsock": "RAWSOCK", "exec": "EXEC", "open": "OUT" if out_dir else "IN "}
    head = heads.get(evt) or f'{"OUT" if out_dir else "IN"}-{evt.upper()}'
    ts = local_time(rec["ts"])
    if evt in NOPATH_EVENTS:
        line = f'{ts} {head} {_who(rec)}'
    elif evt == "drop":
        line = f'{ts} {head} {_path_str(direction, rec)} reason={rec.get("reason")}'
    elif evt == "listen":
        line = f'{ts} {head} {_who(rec)} listen={fmt_addr(rec["local_ip"], rec["local_port"], rec["family"])}'
    else:
        line = f'{ts} {head} {_who(rec)} {_path_str(direction, rec)}'

    if evt == "dns":
        ans = ",".join(rec.get("dns_answers") or [])
        line += f' {rec.get("dns_type")} {rec.get("dns_name")}'
        if ans:
            line += f' => {ans}'
        line += f' rcode={rec.get("dns_rcode")}'
        if rec.get("dns_ms") is not None:
            line += f' time={human_dur(rec["dns_ms"])}'
        if rec.get("dns_tc"):
            line += " tc"
    else:
        if out_dir and rec.get("host_guess"):
            line += f' host_guess={rec["host_guess"]}({rec["host_guess_source"]})'
        if rec.get("service_guess"):
            line += f' svc={rec["service_guess"]}'
        if evt == "close":
            line += (f' dur={human_dur(rec.get("duration_ms"))} tx={human_bytes(rec.get("bytes_tx"))}'
                     f' rx={human_bytes(rec.get("bytes_rx"))} outcome={rec.get("outcome")}')
            if rec.get("reason"):
                line += f' reason={rec["reason"]}'
            if rec.get("retrans"):
                line += f' retrans={rec["retrans"]}'
            if rec.get("srtt_ms") is not None:
                line += f' rtt={rec["srtt_ms"]}ms'
            if rec.get("snd_cwnd"):
                line += f' cwnd={rec["snd_cwnd"]}'
            if rec.get("bytes_retrans"):
                line += f' bytes_retrans={rec["bytes_retrans"]}'
        elif evt == "repeat":
            line += f' repeated={rec.get("count")}'
        elif evt in ("udp", "drop"):
            if (rec.get("count") or 1) > 1:
                line += f' count={rec["count"]}'
            if evt == "drop" and rec.get("pid"):
                line += f' listener={rec["comm"]}[{rec["pid"]}]'
        elif evt == "tls":
            if rec.get("tls_sni"):
                line += f' sni={rec["tls_sni"]}'
            for k, lab in (("tls_ver", "tls"), ("tls_alpn", "alpn"), ("tls_ja4", "ja4"), ("tls_ja3", "ja3")):
                if rec.get(k):
                    line += f' {lab}={rec[k]}'
            if rec.get("tls_partial"):
                line += " partial"
        elif evt == "icmp":
            line += f' type={rec.get("icmp_type")} id={rec.get("icmp_id")} len={rec.get("icmp_len")}'
            if (rec.get("count") or 1) > 1:
                line += f' count={rec["count"]}'
        elif evt == "beacon":
            line += (f' interval={rec.get("beacon_interval_s")}s jitter={rec.get("beacon_jitter")}'
                     f' n={rec.get("count")}')
        elif evt == "tcp_event":
            line += f' reason={rec.get("reason")}'
            if (rec.get("count") or 1) > 1:
                line += f' count={rec["count"]}'
        elif evt == "rawsock":
            line += f' kind={rec.get("sock_kind")} proto={rec.get("sock_proto")}'
        elif evt in ("new_peer", "listen") and rec.get("reason"):
            line += f' reason={rec["reason"]}'
    return line + _tail(rec) + _extras(rec)

def store(direction, rec):
    try:
        LOGGERS[direction].info(format_record(direction, rec))
    except Exception as e:
        print(f"log yazma hatasi ({direction}): {e}", file=sys.stderr, flush=True)

# ------------------------------------------------------------------ filtre kurallari
def _as_list(v):
    return v if isinstance(v, list) else [v]

def _parse_ports(v):
    out = []
    for item in _as_list(v):
        if isinstance(item, bool):
            raise ValueError(f"gecersiz port: {item!r}")
        if isinstance(item, int):
            out.append((item, item))
            continue
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", str(item).strip())
        if not m:
            raise ValueError(f"gecersiz port: {item!r}")
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        out.append((lo, hi))
    return out

_TEXT_FIELDS = ("comm", "exe", "user", "unit", "container", "host", "proto", "service", "reason", "event",
                "ifname", "geo_cc", "ja4")
_REC_KEY = {"service": "service_guess", "ja4": "tls_ja4"}
_PORT_FIELDS = ("port", "remote_port", "local_port")
_CIDR_FIELDS = ("remote_cidr", "local_cidr")
_RULE_KEYS = {"action", "direction", "uid"} | set(_TEXT_FIELDS) | set(_PORT_FIELDS) | set(_CIDR_FIELDS)
_DIRECTIONS = {"out": "outbound", "outbound": "outbound", "in": "inbound", "inbound": "inbound"}

class Rule:
    def __init__(self, spec):
        unknown = set(spec) - _RULE_KEYS
        if unknown:
            raise ValueError(f"bilinmeyen anahtar: {', '.join(sorted(unknown))}")
        self.action = spec.get("action", "log")
        if self.action not in ("log", "ignore", "alert"):
            raise ValueError(f"gecersiz action: {self.action!r} (log|ignore|alert)")
        d = spec.get("direction")
        if d is None:
            self.direction = None
        else:
            key = str(d).lower()
            if key not in _DIRECTIONS:
                raise ValueError(f"gecersiz direction: {d!r}")
            self.direction = _DIRECTIONS[key]
        self.uids = [int(x) for x in _as_list(spec["uid"])] if "uid" in spec else None
        self.text = {k: [str(x) for x in _as_list(spec[k])] for k in _TEXT_FIELDS if k in spec}
        self.ports = {k: _parse_ports(spec[k]) for k in _PORT_FIELDS if k in spec}
        self.cidrs = {k: [ipaddress.ip_network(str(x), strict=False) for x in _as_list(spec[k])]
                      for k in _CIDR_FIELDS if k in spec}

    def matches(self, direction, rec):
        if self.direction is not None and self.direction != direction:
            return False
        if self.uids is not None and rec.get("uid") not in self.uids:
            return False
        for key, patterns in self.text.items():
            if key == "host":
                evn = rec.get("event")
                val = (rec.get("dns_name") if evn == "dns" else
                       rec.get("tls_sni") if evn == "tls" else rec.get("host_guess")) or ""
            else:
                val = rec.get(_REC_KEY.get(key, key)) or ""
            if not any(fnmatch.fnmatchcase(val, p) for p in patterns):
                return False
        for key, ranges in self.ports.items():
            if key == "port":
                port = rec["remote_port"] if direction == "outbound" else rec["local_port"]
            else:
                port = rec.get(key)
            if port is None or not any(lo <= port <= hi for lo, hi in ranges):
                return False
        for key, nets in self.cidrs.items():
            try:
                addr = _ip_obj(rec["remote_ip" if key == "remote_cidr" else "local_ip"])
            except Exception:
                return False
            if not any(addr in n for n in nets):
                return False
        return True

def load_rules(path):
    rules = []
    for pat in ARGS.ignore_comm:
        rules.append(Rule({"action": "ignore", "comm": [pat]}))
    for port in ARGS.ignore_port:
        rules.append(Rule({"action": "ignore", "port": [port]}))
    default = "log"
    if path:
        with open(path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        if not isinstance(cfg, dict):
            raise ValueError("kok oge bir nesne olmali")
        extra = set(cfg) - {"default", "rules"}
        if extra:
            raise ValueError(f"bilinmeyen ust duzey anahtar: {', '.join(sorted(extra))}")
        default = cfg.get("default", "log")
        if default not in ("log", "ignore"):
            raise ValueError(f"gecersiz default: {default!r} (log|ignore)")
        specs = cfg.get("rules", [])
        if not isinstance(specs, list):
            raise ValueError("'rules' bir liste olmali")
        for i, spec in enumerate(specs, 1):
            if not isinstance(spec, dict):
                raise ValueError(f"kural #{i}: nesne olmali")
            try:
                rules.append(Rule(spec))
            except (ValueError, KeyError, TypeError) as e:
                raise ValueError(f"kural #{i}: {e}") from None
    return rules, default

try:
    RULES, RULES_DEFAULT = load_rules(ARGS.config)
except (OSError, ValueError) as e:
    print(f"Kural hatasi: {e}", file=sys.stderr)
    sys.exit(2)

def rules_action(direction, rec):
    for r in RULES:
        if r.matches(direction, rec):
            return r.action
    return RULES_DEFAULT

# ------------------------------------------------------------------ eBPF Program
BPF_PROGRAM = r"""
#ifndef KBUILD_MODNAME
#define KBUILD_MODNAME "sniper"
#endif
#include <uapi/linux/ptrace.h>
#include <uapi/linux/in.h>
#include <linux/ptrace.h>
#include <linux/tcp.h>
#include <net/sock.h>
#include <bcc/proto.h>

#define HOST_LEN 256
#define ST_ESTABLISHED 1
#define ST_SYN_SENT    2
#define ST_SYN_RECV    3
#define ST_CLOSE       7
#define ST_LISTEN      10

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define V4MAP_MARK 0xffff0000u
#else
#define V4MAP_MARK 0x0000ffffu
#endif
#define IS_V4MAPPED(a) ((a)[0] == 0 && (a)[1] == 0 && (a)[2] == V4MAP_MARK)
#define COPY6(d, s) do { (d)[0] = (s)[0]; (d)[1] = (s)[1]; (d)[2] = (s)[2]; (d)[3] = (s)[3]; } while (0)
#define SSL_CTRL_SET_TLSEXT_HOSTNAME 55
#define TLSEXT_NAMETYPE_host_name 0

struct ipv4_event_t {
    u64 ts_us;
    u64 sk;
    u32 pid;
    u32 uid;
    u32 saddr;
    u32 daddr;
    u16 sport;
    u16 dport;
    u32 netns;
    char comm[TASK_COMM_LEN];
};

struct ipv6_event_t {
    u64 ts_us;
    u64 sk;
    u32 pid;
    u32 uid;
    u32 saddr[4];
    u32 daddr[4];
    u16 sport;
    u16 dport;
    u32 netns;
    char comm[TASK_COMM_LEN];
};

struct host_event_t {
    u64 ts_us;
    u32 pid;
    u32 uid;
    u8 source;
    char host[HOST_LEN];
};

struct conn_t {
    u64 start_ns;
    u32 pid;
    u32 uid;
    u32 saddr[4];
    u32 daddr[4];
    u16 sport;
    u16 dport;
    u16 family;
    u8 dir;
    u8 established;
    u32 netns;
    char comm[TASK_COMM_LEN];
};

struct close_event_t {
    u64 ts_us;
    u64 sk;
    u64 dur_us;
    u64 tx_bytes;
    u64 rx_bytes;
    u32 pid;
    u32 uid;
    u32 saddr[4];
    u32 daddr[4];
    u16 sport;
    u16 dport;
    u16 family;
    u8 dir;
    u8 established;
    int err;
    u32 retrans;
    u32 netns;
    u32 srtt_us;
    u32 snd_cwnd;
    u32 mss;
    u64 bytes_retrans;
    char comm[TASK_COMM_LEN];
};

struct listen_event_t {
    u64 ts_us;
    u32 pid;
    u32 uid;
    u32 saddr[4];
    u16 sport;
    u16 family;
    u32 netns;
    u32 proto;   // 6=tcp listen, 17=udp bind
    char comm[TASK_COMM_LEN];
};

struct sa4_t { u16 fam; u16 port; u32 addr; };
struct sa6_t { u16 fam; u16 port; u32 flow; u32 addr[4]; };

#ifndef NO_NETNS
static __always_inline u32 net_netns(struct net *net) {
    u32 inum = 0;
    if (net)
        bpf_probe_read_kernel(&inum, sizeof(inum), &net->ns.inum);
    return inum;
}
static __always_inline u32 sk_netns(struct sock *sk) {
    struct net *net = NULL;
    bpf_probe_read_kernel(&net, sizeof(net), &sk->__sk_common.skc_net.net);
    return net_netns(net);
}
#else
#define net_netns(n) 0
#define sk_netns(s) 0
#endif

#define K_UDP         1
#define K_NO_LISTENER 2
#define K_ACCEPTQ     3
#define K_HS_FAILED   4
#define K_SYNACK_RTX  5
#define K_RST_SENT    6
#define K_UDP_IN      7
#define K_RETRANS     8
#define K_TCPRST      9

#ifndef NET_WINDOW_NS
#define NET_WINDOW_NS 10000000000ULL
#endif
#ifndef NET_BURST
#define NET_BURST 500
#endif

#if !defined(NO_UDP) || !defined(NO_DROPS) || !defined(NO_TCPHEALTH)
struct rl_key_t {
    u32 raddr[4];
    u32 pid;
    u16 port;
    u16 sport; // Sadece dport == 53 icin doldurulur
    u8 kind;
    u8 pad;
};

struct rl_val_t {
    u64 last_ns;
    u32 suppressed;
    u32 pad;
};

struct rl_bucket_t {
    u64 sec;
    u32 n;
    u32 shed;
};

BPF_TABLE("lru_hash", struct rl_key_t, struct rl_val_t, rl_state, 32768);
BPF_ARRAY(rl_budget, struct rl_bucket_t, 16);

static __always_inline u32 rl_check(struct rl_key_t *k) {
    u64 now = bpf_ktime_get_ns();
    u32 n = 1;
    struct rl_val_t *v = rl_state.lookup(k);
    if (v) {
        if (now - v->last_ns < NET_WINDOW_NS) {
            v->suppressed += 1;
            return 0;
        }
        n = v->suppressed + 1;
        v->last_ns = now;
        v->suppressed = 0;
    } else {
        struct rl_val_t nv = {};
        nv.last_ns = now;
        rl_state.update(k, &nv);
    }
    u32 kind = k->kind;
    struct rl_bucket_t *bk = rl_budget.lookup(&kind);
    if (bk == 0) return 0;
    u64 sec = now / 1000000000ULL;
    if (bk->sec != sec) {
        bk->sec = sec;
        bk->n = 0;
    }
    if (bk->n >= NET_BURST) {
        bk->shed += 1;
        return 0;
    }
    bk->n += 1;
    return n;
}
#endif

BPF_HASH(currsock, u64, struct sock *);
BPF_PERF_OUTPUT(ipv4_out_events);
BPF_PERF_OUTPUT(ipv6_out_events);
BPF_PERF_OUTPUT(ipv4_in_events);
BPF_PERF_OUTPUT(ipv6_in_events);
BPF_PERF_OUTPUT(host_events);
BPF_PERF_OUTPUT(listen_events);

#ifndef NO_LIFECYCLE
BPF_TABLE("lru_hash", u64, struct conn_t, conns, 65536);
BPF_PERF_OUTPUT(close_events);

static __always_inline void track4(u64 sk, u32 pid, u32 uid, u32 saddr, u32 daddr,
                                   u16 sport, u16 dport, u8 dir, u8 st, u32 netns) {
    if (st == ST_CLOSE) return;
    struct conn_t c = {};
    c.start_ns = bpf_ktime_get_ns();
    c.pid = pid;
    c.uid = uid;
    c.saddr[0] = saddr;
    c.daddr[0] = daddr;
    c.sport = sport;
    c.dport = dport;
    c.family = 2;
    c.dir = dir;
    c.netns = netns;
    c.established = (st != ST_SYN_SENT && st != ST_SYN_RECV);
    bpf_get_current_comm(&c.comm, sizeof(c.comm));
    conns.update(&sk, &c);
}

static __always_inline void track6(u64 sk, u32 pid, u32 uid, u32 *s, u32 *d,
                                   u16 sport, u16 dport, u8 dir, u8 st, u32 netns) {
    if (st == ST_CLOSE) return;
    struct conn_t c = {};
    c.start_ns = bpf_ktime_get_ns();
    c.pid = pid;
    c.uid = uid;
    COPY6(c.saddr, s);
    COPY6(c.daddr, d);
    c.sport = sport;
    c.dport = dport;
    c.family = 10;
    c.dir = dir;
    c.netns = netns;
    c.established = (st != ST_SYN_SENT && st != ST_SYN_RECV);
    bpf_get_current_comm(&c.comm, sizeof(c.comm));
    conns.update(&sk, &c);
}
#else
#define track4(...) do { } while (0)
#define track6(...) do { } while (0)
#endif

/* ---------------- GIDEN (connect) ---------------- */
int trace_connect_entry(struct pt_regs *ctx, struct sock *sk) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    currsock.update(&pid_tgid, &sk);
    return 0;
}

int trace_connect_v4_return(struct pt_regs *ctx) {
    int ret = PT_REGS_RC(ctx);
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct sock **skpp = currsock.lookup(&pid_tgid);
    if (skpp == 0) return 0;
    if (ret != 0) { currsock.delete(&pid_tgid); return 0; }
    struct sock *sk = *skpp;
    u16 dport = 0, sport = 0;
    u32 saddr = 0, daddr = 0;
    u8 st = 0;
    bpf_probe_read_kernel(&sport, sizeof(sport), &sk->__sk_common.skc_num);
    bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
    bpf_probe_read_kernel(&saddr, sizeof(saddr), &sk->__sk_common.skc_rcv_saddr);
    bpf_probe_read_kernel(&daddr, sizeof(daddr), &sk->__sk_common.skc_daddr);
    bpf_probe_read_kernel(&st, sizeof(st), (void *)&sk->__sk_common.skc_state);
    struct ipv4_event_t evt = {};
    evt.ts_us = bpf_ktime_get_ns() / 1000;
    evt.sk = (u64)sk;
    evt.pid = pid_tgid >> 32;
    evt.uid = bpf_get_current_uid_gid();
    evt.saddr = saddr;
    evt.daddr = daddr;
    evt.sport = sport;
    evt.dport = ntohs(dport);
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));
    evt.netns = sk_netns(sk);
    ipv4_out_events.perf_submit(ctx, &evt, sizeof(evt));
    track4((u64)sk, evt.pid, evt.uid, saddr, daddr, sport, evt.dport, 1, st, evt.netns);
    currsock.delete(&pid_tgid);
    return 0;
}

int trace_connect_v6_return(struct pt_regs *ctx) {
    int ret = PT_REGS_RC(ctx);
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct sock **skpp = currsock.lookup(&pid_tgid);
    if (skpp == 0) return 0;
    if (ret != 0) { currsock.delete(&pid_tgid); return 0; }
    struct sock *sk = *skpp;
    u16 dport = 0, sport = 0;
    u32 s4 = 0;
    u8 st = 0;
    u32 s6[4] = {}, d6[4] = {};
    bpf_probe_read_kernel(&sport, sizeof(sport), &sk->__sk_common.skc_num);
    bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
    bpf_probe_read_kernel(&s4, sizeof(s4), &sk->__sk_common.skc_rcv_saddr);
    bpf_probe_read_kernel(&st, sizeof(st), (void *)&sk->__sk_common.skc_state);
    bpf_probe_read_kernel(&s6, sizeof(s6), sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
    bpf_probe_read_kernel(&d6, sizeof(d6), sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32);
    if (IS_V4MAPPED(d6)) {
        struct ipv4_event_t evt = {};
        evt.ts_us = bpf_ktime_get_ns() / 1000;
        evt.sk = (u64)sk;
        evt.pid = pid_tgid >> 32;
        evt.uid = bpf_get_current_uid_gid();
        evt.saddr = IS_V4MAPPED(s6) ? s6[3] : s4;
        evt.daddr = d6[3];
        evt.sport = sport;
        evt.dport = ntohs(dport);
        bpf_get_current_comm(&evt.comm, sizeof(evt.comm));
        evt.netns = sk_netns(sk);
        ipv4_out_events.perf_submit(ctx, &evt, sizeof(evt));
        track4((u64)sk, evt.pid, evt.uid, evt.saddr, evt.daddr, sport, evt.dport, 1, st, evt.netns);
    } else {
        struct ipv6_event_t evt = {};
        evt.ts_us = bpf_ktime_get_ns() / 1000;
        evt.sk = (u64)sk;
        evt.pid = pid_tgid >> 32;
        evt.uid = bpf_get_current_uid_gid();
        COPY6(evt.saddr, s6);
        COPY6(evt.daddr, d6);
        evt.sport = sport;
        evt.dport = ntohs(dport);
        bpf_get_current_comm(&evt.comm, sizeof(evt.comm));
        evt.netns = sk_netns(sk);
        ipv6_out_events.perf_submit(ctx, &evt, sizeof(evt));
        track6((u64)sk, evt.pid, evt.uid, s6, d6, sport, evt.dport, 1, st, evt.netns);
    }
    currsock.delete(&pid_tgid);
    return 0;
}

/* ---------------- GELEN (accept) ---------------- */
int trace_accept_return(struct pt_regs *ctx) {
    struct sock *newsk = (struct sock *)PT_REGS_RC(ctx);
    if (newsk == NULL) return 0;
    u16 family = 0, lport = 0, rport = 0;
    u32 laddr4 = 0, raddr4 = 0;
    u8 st = 0;
    u32 l6[4] = {}, r6[4] = {};
    bpf_probe_read_kernel(&family, sizeof(family), &newsk->__sk_common.skc_family);
    bpf_probe_read_kernel(&lport, sizeof(lport), &newsk->__sk_common.skc_num);
    bpf_probe_read_kernel(&rport, sizeof(rport), &newsk->__sk_common.skc_dport);
    bpf_probe_read_kernel(&laddr4, sizeof(laddr4), &newsk->__sk_common.skc_rcv_saddr);
    bpf_probe_read_kernel(&raddr4, sizeof(raddr4), &newsk->__sk_common.skc_daddr);
    bpf_probe_read_kernel(&st, sizeof(st), (void *)&newsk->__sk_common.skc_state);
    if (family == 10) {
        bpf_probe_read_kernel(&l6, sizeof(l6), newsk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        bpf_probe_read_kernel(&r6, sizeof(r6), newsk->__sk_common.skc_v6_daddr.in6_u.u6_addr32);
    }
    u64 pid_tgid = bpf_get_current_pid_tgid();
    int mapped = (family == 10) && IS_V4MAPPED(r6);
    if (family == 2 || mapped) {
        struct ipv4_event_t evt = {};
        evt.ts_us = bpf_ktime_get_ns() / 1000;
        evt.sk = (u64)newsk;
        evt.pid = pid_tgid >> 32;
        evt.uid = bpf_get_current_uid_gid();
        if (mapped) {
            evt.saddr = IS_V4MAPPED(l6) ? l6[3] : laddr4;
            evt.daddr = r6[3] ? r6[3] : raddr4;
        } else {
            evt.saddr = laddr4;
            evt.daddr = raddr4;
        }
        evt.sport = lport;
        evt.dport = ntohs(rport);
        bpf_get_current_comm(&evt.comm, sizeof(evt.comm));
        evt.netns = sk_netns(newsk);
        ipv4_in_events.perf_submit(ctx, &evt, sizeof(evt));
        track4((u64)newsk, evt.pid, evt.uid, evt.saddr, evt.daddr, lport, evt.dport, 2, st, evt.netns);
    } else if (family == 10) {
        struct ipv6_event_t evt = {};
        evt.ts_us = bpf_ktime_get_ns() / 1000;
        evt.sk = (u64)newsk;
        evt.pid = pid_tgid >> 32;
        evt.uid = bpf_get_current_uid_gid();
        COPY6(evt.saddr, l6);
        COPY6(evt.daddr, r6);
        evt.sport = lport;
        evt.dport = ntohs(rport);
        bpf_get_current_comm(&evt.comm, sizeof(evt.comm));
        evt.netns = sk_netns(newsk);
        ipv6_in_events.perf_submit(ctx, &evt, sizeof(evt));
        track6((u64)newsk, evt.pid, evt.uid, l6, r6, lport, evt.dport, 2, st, evt.netns);
    }
    return 0;
}

/* ---------------- LISTEN (TCP listen + UDP bind) ---------------- */
static __always_inline void listen_emit(struct pt_regs *ctx, u16 family, u32 *addr, u16 port,
                                        u32 netns, u32 proto) {
    struct listen_event_t evt = {};
    evt.ts_us = bpf_ktime_get_ns() / 1000;
    evt.pid = bpf_get_current_pid_tgid() >> 32;
    evt.uid = bpf_get_current_uid_gid();
    if (family == 2) {
        evt.saddr[0] = addr[0];
    } else {
        COPY6(evt.saddr, addr);
    }
    evt.sport = port;
    evt.family = family;
    evt.netns = netns;
    evt.proto = proto;
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));
    listen_events.perf_submit(ctx, &evt, sizeof(evt));
}

int trace_inet_listen(struct pt_regs *ctx, struct socket *sock) {
    if (!sock) return 0;
    struct sock *sk = sock->sk;
    if (!sk) return 0;
    u16 family = 0, lport = 0;
    u32 laddr4 = 0;
    u32 l6[4] = {};
    bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family);
    bpf_probe_read_kernel(&lport, sizeof(lport), &sk->__sk_common.skc_num);
    if (lport == 0) return 0;
    u32 ns = sk_netns(sk);
    if (family == 2) {
        bpf_probe_read_kernel(&laddr4, sizeof(laddr4), &sk->__sk_common.skc_rcv_saddr);
        l6[0] = laddr4;
        listen_emit(ctx, 2, l6, lport, ns, 6);
    } else if (family == 10) {
        bpf_probe_read_kernel(&l6, sizeof(l6), sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        listen_emit(ctx, 10, l6, lport, ns, 6);
    }
    return 0;
}

/* UDP (SOCK_DGRAM) bind denemesi: inet_bind / inet6_bind. Port 0 (gecici port) atlanir. */
int trace_inet_bind(struct pt_regs *ctx, struct socket *sock, void *uaddr) {
    if (!sock || !uaddr) return 0;
    short type = 0;
    struct sock *sk = NULL;
    bpf_probe_read_kernel(&type, sizeof(type), &sock->type);
    if (type != 2) return 0;
    bpf_probe_read_kernel(&sk, sizeof(sk), &sock->sk);
    if (!sk) return 0;
    u16 nf = 0;
    bpf_probe_read_kernel(&nf, sizeof(nf), uaddr);
    u32 a6[4] = {};
    u32 ns = sk_netns(sk);
    if (nf == 2) {
        struct sa4_t a = {};
        bpf_probe_read_kernel(&a, sizeof(a), uaddr);
        u16 port = ntohs(a.port);
        if (port == 0) return 0;
        a6[0] = a.addr;
        listen_emit(ctx, 2, a6, port, ns, 17);
    } else if (nf == 10) {
        struct sa6_t a = {};
        bpf_probe_read_kernel(&a, sizeof(a), uaddr);
        u16 port = ntohs(a.port);
        if (port == 0) return 0;
        COPY6(a6, a.addr);
        if (IS_V4MAPPED(a6)) {
            u32 v4 = a6[3];
            a6[0] = v4; a6[1] = 0; a6[2] = 0; a6[3] = 0;
            listen_emit(ctx, 2, a6, port, ns, 17);
        } else {
            listen_emit(ctx, 10, a6, port, ns, 17);
        }
    }
    return 0;
}

/* ---------------- RAW / PACKET / ICMP soket olusturma ---------------- */
struct rawsock_event_t {
    u64 ts_us;
    u32 pid;
    u32 uid;
    u32 netns;
    u16 kind;      // 1=inet raw, 2=icmp dgram (ping soketi), 3=af_packet
    u16 protocol;
    char comm[TASK_COMM_LEN];
};
BPF_PERF_OUTPUT(rawsock_events);

static __always_inline int rawsock_emit(struct pt_regs *ctx, u32 netns, u16 kind, u16 protocol) {
    struct rawsock_event_t e = {};
    e.ts_us = bpf_ktime_get_ns() / 1000;
    e.pid = bpf_get_current_pid_tgid() >> 32;
    e.uid = bpf_get_current_uid_gid();
    e.netns = netns;
    e.kind = kind;
    e.protocol = protocol;
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    rawsock_events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

int trace_inet_create(struct pt_regs *ctx, struct net *net, struct socket *sock, int protocol, int kern) {
    if (kern || !sock) return 0;
    short type = 0;
    bpf_probe_read_kernel(&type, sizeof(type), &sock->type);
    if (type == 3) return rawsock_emit(ctx, net_netns(net), 1, (u16)protocol);
    if (type == 2 && (protocol == 1 || protocol == 58)) return rawsock_emit(ctx, net_netns(net), 2, (u16)protocol);
    return 0;
}

int trace_packet_create(struct pt_regs *ctx, struct net *net, struct socket *sock, int protocol, int kern) {
    if (kern || !sock) return 0;
    short type = 0;
    bpf_probe_read_kernel(&type, sizeof(type), &sock->type);
    if (type != 2 && type != 3) return 0;
    return rawsock_emit(ctx, net_netns(net), 3, ntohs((u16)protocol));
}

/* ---------------- EXEC (kisa omurlu surecler icin exe/cmdline/ppid) ---------------- */
#ifndef NO_EXEC
#define EXEC_FN_LEN 128
#define EXEC_ARGV_LEN 192
struct exec_event_t {
    u64 ts_us;
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 argv_len;
    char comm[TASK_COMM_LEN];
    char fn[EXEC_FN_LEN];
    char argv[EXEC_ARGV_LEN];
};
BPF_PERF_OUTPUT(exec_events);
BPF_PERCPU_ARRAY(exec_scratch, struct exec_event_t, 1);

TRACEPOINT_PROBE(sched, sched_process_exec) {
    u32 z = 0;
    struct exec_event_t *e = exec_scratch.lookup(&z);
    if (e == 0) return 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = NULL;
    e->ts_us = bpf_ktime_get_ns() / 1000;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid();
    e->ppid = 0;
    e->argv_len = 0;
    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    if (parent)
        bpf_probe_read_kernel(&e->ppid, sizeof(e->ppid), &parent->tgid);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    unsigned int off = args->data_loc_filename & 0xFFFF;
    e->fn[0] = 0;
    bpf_probe_read_kernel_str(&e->fn, sizeof(e->fn), (char *)args + off);
#ifdef WITH_CMD
    struct mm_struct *mm = NULL;
    unsigned long arg_start = 0, arg_end = 0;
    bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm);
    if (mm) {
        bpf_probe_read_kernel(&arg_start, sizeof(arg_start), &mm->arg_start);
        bpf_probe_read_kernel(&arg_end, sizeof(arg_end), &mm->arg_end);
        if (arg_end > arg_start) {
            u32 len = arg_end - arg_start;
            if (len > EXEC_ARGV_LEN - 1) len = EXEC_ARGV_LEN - 1;
            if (bpf_probe_read_user(&e->argv, len, (void *)arg_start) == 0)
                e->argv_len = len;
        }
    }
#endif
    exec_events.perf_submit(args, e, sizeof(*e));
    return 0;
}
#endif

#ifndef NO_LIFECYCLE
TRACEPOINT_PROBE(sock, inet_sock_set_state) {
    if (args->protocol != IPPROTO_TCP) return 0;
    u64 key = (u64)args->skaddr;
    int ns = args->newstate;
    if (ns == ST_ESTABLISHED) {
        struct conn_t *ce = conns.lookup(&key);
        if (ce) ce->established = 1;
        return 0;
    }
    if (ns != ST_CLOSE) return 0;
    struct conn_t *c = conns.lookup(&key);
    if (c == 0) return 0;
    u64 now = bpf_ktime_get_ns();
    struct close_event_t evt = {};
    evt.ts_us = now / 1000;
    evt.sk = key;
    evt.dur_us = (now - c->start_ns) / 1000;
    evt.pid = c->pid;
    evt.uid = c->uid;
    COPY6(evt.saddr, c->saddr);
    COPY6(evt.daddr, c->daddr);
    evt.sport = c->sport;
    evt.dport = c->dport;
    evt.family = c->family;
    evt.dir = c->dir;
    evt.established = c->established;
    evt.netns = c->netns;
    __builtin_memcpy(evt.comm, c->comm, sizeof(evt.comm));
    struct sock *sk = (struct sock *)args->skaddr;
    struct tcp_sock *tp = (struct tcp_sock *)sk;
    bpf_probe_read_kernel(&evt.err, sizeof(evt.err), &sk->sk_err);
    bpf_probe_read_kernel(&evt.retrans, sizeof(evt.retrans), &tp->total_retrans);
#ifndef NO_TCPHEALTH
    bpf_probe_read_kernel(&evt.srtt_us, sizeof(evt.srtt_us), &tp->srtt_us);
    bpf_probe_read_kernel(&evt.snd_cwnd, sizeof(evt.snd_cwnd), &tp->snd_cwnd);
    bpf_probe_read_kernel(&evt.mss, sizeof(evt.mss), &tp->mss_cache);
#ifndef NO_BYTES
    bpf_probe_read_kernel(&evt.bytes_retrans, sizeof(evt.bytes_retrans), &tp->bytes_retrans);
#endif
#endif
#ifndef NO_BYTES
    bpf_probe_read_kernel(&evt.rx_bytes, sizeof(evt.rx_bytes), &tp->bytes_received);
    bpf_probe_read_kernel(&evt.tx_bytes, sizeof(evt.tx_bytes), &tp->bytes_acked);
#endif
    close_events.perf_submit(args, &evt, sizeof(evt));
    conns.delete(&key);
    return 0;
}

#ifndef NO_TCPHEALTH
struct tcpev_event_t {
    u64 ts_us;
    u64 sk;
    u32 pid;
    u32 uid;
    u32 saddr[4];
    u32 daddr[4];
    u16 sport;
    u16 dport;
    u16 family;
    u8 dir;
    u8 kind;
    u32 count;
    u32 netns;
    char comm[TASK_COMM_LEN];
};
BPF_PERF_OUTPUT(tcpev_events);

static __always_inline void tcpev_emit(void *ctx, u64 key, u8 kind) {
    struct conn_t *c = conns.lookup(&key);
    if (c == 0) return;
    struct rl_key_t k = {};
    k.kind = kind;
    k.pid = c->pid;
    k.port = c->dport;
    COPY6(k.raddr, c->daddr);
    u32 n = rl_check(&k);
    if (n == 0) return;
    struct tcpev_event_t e = {};
    e.ts_us = bpf_ktime_get_ns() / 1000;
    e.sk = key;
    e.pid = c->pid;
    e.uid = c->uid;
    COPY6(e.saddr, c->saddr);
    COPY6(e.daddr, c->daddr);
    e.sport = c->sport;
    e.dport = c->dport;
    e.family = c->family;
    e.dir = c->dir;
    e.kind = kind;
    e.count = n;
    e.netns = c->netns;
    __builtin_memcpy(e.comm, c->comm, sizeof(e.comm));
    tcpev_events.perf_submit(ctx, &e, sizeof(e));
}

TRACEPOINT_PROBE(tcp, tcp_retransmit_skb) {
    tcpev_emit(args, (u64)args->skaddr, K_RETRANS);
    return 0;
}

TRACEPOINT_PROBE(tcp, tcp_receive_reset) {
    tcpev_emit(args, (u64)args->skaddr, K_TCPRST);
    return 0;
}
#endif
#endif

#ifndef NO_UDP
struct udp_event_t {
    u64 ts_us;
    u32 pid;
    u32 uid;
    u32 saddr[4];
    u32 daddr[4];
    u16 sport;
    u16 dport;
    u16 family;
    u16 pad;
    u32 count;
    u32 netns;
    char comm[TASK_COMM_LEN];
};

struct udp_in_event_t {
    u64 ts_us;
    u32 raddr[4];
    u32 laddr[4];
    u16 rport;
    u16 lport;
    u16 family;
    u8 pad;
    u32 count;
    u32 netns;
};

BPF_PERF_OUTPUT(udp_events);
BPF_PERF_OUTPUT(udp_in_events);

static __always_inline int udp_handle(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, int from_v6) {
    void *name = 0;
    u16 skfam = 0, sport = 0, dport = 0, fam = 0;
    u32 s4 = 0, d4 = 0;
    u32 s6[4] = {}, d6[4] = {};
    
    bpf_probe_read_kernel(&name, sizeof(name), &msg->msg_name);
    bpf_probe_read_kernel(&skfam, sizeof(skfam), &sk->__sk_common.skc_family);
    bpf_probe_read_kernel(&sport, sizeof(sport), &sk->__sk_common.skc_num);
    bpf_probe_read_kernel(&s4, sizeof(s4), &sk->__sk_common.skc_rcv_saddr);
    if (skfam == 10)
        bpf_probe_read_kernel(&s6, sizeof(s6), &sk->__sk_common.skc_v6_rcv_saddr);

    if (name) {
        u16 nf = 0;
        bpf_probe_read_kernel(&nf, sizeof(nf), name);
        if (nf == 2) {
            struct sa4_t a = {};
            bpf_probe_read_kernel(&a, sizeof(a), name);
            fam = 2;
            d4 = a.addr;
            dport = ntohs(a.port);
        } else if (nf == 10) {
            struct sa6_t a = {};
            bpf_probe_read_kernel(&a, sizeof(a), name);
            fam = 10;
            COPY6(d6, a.addr);
            dport = ntohs(a.port);
            if (IS_V4MAPPED(d6)) { fam = 2; d4 = d6[3]; }
        } else {
            return 0;
        }
    } else {
        bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
        dport = ntohs(dport);
        if (skfam == 2) {
            fam = 2;
            bpf_probe_read_kernel(&d4, sizeof(d4), &sk->__sk_common.skc_daddr);
        } else if (skfam == 10) {
            fam = 10;
            bpf_probe_read_kernel(&d6, sizeof(d6), &sk->__sk_common.skc_v6_daddr);
            if (IS_V4MAPPED(d6)) { fam = 2; d4 = d6[3]; }
        } else {
            return 0;
        }
    }
    if (dport == 0) return 0;
    if (from_v6 && fam == 2) return 0;

    struct udp_event_t e = {};
    e.pid = bpf_get_current_pid_tgid() >> 32;
    e.uid = bpf_get_current_uid_gid();
    e.sport = sport;
    e.dport = dport;
    e.family = fam;
    if (fam == 2) {
        e.saddr[0] = (skfam == 10 && IS_V4MAPPED(s6)) ? s6[3] : s4;
        e.daddr[0] = d4;
    } else {
        COPY6(e.saddr, s6);
        COPY6(e.daddr, d6);
    }
    
    struct rl_key_t k = {};
    k.kind = K_UDP;
    k.pid = e.pid;
    k.port = dport;
    k.sport = (dport == 53) ? sport : 0;
    COPY6(k.raddr, e.daddr);
    
    u32 n = rl_check(&k);
    if (n == 0) return 0;
    
    e.ts_us = bpf_ktime_get_ns() / 1000;
    e.count = n;
    e.netns = sk_netns(sk);
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    udp_events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

int trace_udp_sendmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg) {
    return udp_handle(ctx, sk, msg, 0);
}
int trace_udpv6_sendmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg) {
    return udp_handle(ctx, sk, msg, 1);
}

// Gelen UDP (kprobe)
int trace_udp_queue_rcv_skb(struct pt_regs *ctx, struct sock *sk, struct sk_buff *skb) {
    unsigned char *head = 0;
    u16 nh = 0, th = 0, sp = 0, dp = 0;
    u8 ver = 0;
    struct udp_in_event_t e = {};
    
    bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
    bpf_probe_read_kernel(&nh, sizeof(nh), &skb->network_header);
    bpf_probe_read_kernel(&th, sizeof(th), &skb->transport_header);
    if (head == 0 || nh == 0xffff || th == 0xffff) return 0;
    
    bpf_probe_read_kernel(&ver, sizeof(ver), head + nh);
    ver = ver >> 4;
    if (ver != 4 && ver != 6) return 0;
    
    bpf_probe_read_kernel(&sp, sizeof(sp), head + th);
    bpf_probe_read_kernel(&dp, sizeof(dp), head + th + 2);
    
    e.rport = ntohs(sp);
    e.lport = ntohs(dp);
    
    if (ver == 4) {
        e.family = 2;
        bpf_probe_read_kernel(&e.raddr[0], 4, head + nh + 12);
        bpf_probe_read_kernel(&e.laddr[0], 4, head + nh + 16);
    } else {
        e.family = 10;
        bpf_probe_read_kernel(&e.raddr, sizeof(e.raddr), head + nh + 8);
        bpf_probe_read_kernel(&e.laddr, sizeof(e.laddr), head + nh + 24);
    }
    
    struct rl_key_t k = {};
    k.kind = K_UDP_IN;
    k.port = e.lport;
    k.sport = (e.lport == 53) ? e.rport : 0;
    COPY6(k.raddr, e.raddr);
    
    u32 n = rl_check(&k);
    if (n == 0) return 0;
    
    e.ts_us = bpf_ktime_get_ns() / 1000;
    e.count = n;
    e.netns = sk_netns(sk);
    udp_in_events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}
#endif

#ifndef NO_DROPS
struct drop_event_t {
    u64 ts_us;
    u32 raddr[4];
    u32 laddr[4];
    u16 rport;
    u16 lport;
    u16 family;
    u8 kind;
    u8 pad;
    u32 count;
};
BPF_PERF_OUTPUT(drop_events);
BPF_PERCPU_ARRAY(synrecv_req, u64, 1);

static __always_inline void drop_emit(struct pt_regs *ctx, struct drop_event_t *e) {
    struct rl_key_t k = {};
    k.kind = e->kind;
    k.port = e->lport;
    k.sport = 0;
    COPY6(k.raddr, e->raddr);
    u32 n = rl_check(&k);
    if (n == 0) return;
    e->count = n;
    e->ts_us = bpf_ktime_get_ns() / 1000;
    drop_events.perf_submit(ctx, e, sizeof(*e));
}

static __always_inline void drop_from_req(struct pt_regs *ctx, void *req, u8 kind) {
    struct sock_common *sc = (struct sock_common *)req;
    struct drop_event_t e = {};
    u16 fam = 0, rport = 0, lport = 0;
    bpf_probe_read_kernel(&fam, sizeof(fam), &sc->skc_family);
    bpf_probe_read_kernel(&rport, sizeof(rport), &sc->skc_dport);
    bpf_probe_read_kernel(&lport, sizeof(lport), &sc->skc_num);
    if (fam == 2) {
        bpf_probe_read_kernel(&e.raddr[0], 4, &sc->skc_daddr);
        bpf_probe_read_kernel(&e.laddr[0], 4, &sc->skc_rcv_saddr);
    } else if (fam == 10) {
        bpf_probe_read_kernel(&e.raddr, sizeof(e.raddr), &sc->skc_v6_daddr);
        bpf_probe_read_kernel(&e.laddr, sizeof(e.laddr), &sc->skc_v6_rcv_saddr);
    } else {
        return;
    }
    e.rport = ntohs(rport);
    e.lport = lport;
    e.family = fam;
    e.kind = kind;
    drop_emit(ctx, &e);
}

static __always_inline void drop_from_skb(struct pt_regs *ctx, struct sk_buff *skb, u8 kind,
                                          int reset_probe, int has_sk) {
    unsigned char *head = 0;
    u16 nh = 0, th = 0, sp = 0, dp = 0;
    u8 ver = 0, fl = 0;
    struct drop_event_t e = {};
    bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
    bpf_probe_read_kernel(&nh, sizeof(nh), &skb->network_header);
    bpf_probe_read_kernel(&th, sizeof(th), &skb->transport_header);
    if (head == 0 || nh == 0xffff || th == 0xffff) return;
    bpf_probe_read_kernel(&ver, sizeof(ver), head + nh);
    ver = ver >> 4;
    bpf_probe_read_kernel(&sp, sizeof(sp), head + th);
    bpf_probe_read_kernel(&dp, sizeof(dp), head + th + 2);
    bpf_probe_read_kernel(&fl, sizeof(fl), head + th + 13);
    if (ver == 4) {
        e.family = 2;
        bpf_probe_read_kernel(&e.raddr[0], 4, head + nh + 12);
        bpf_probe_read_kernel(&e.laddr[0], 4, head + nh + 16);
    } else if (ver == 6) {
        e.family = 10;
        bpf_probe_read_kernel(&e.raddr, sizeof(e.raddr), head + nh + 8);
        bpf_probe_read_kernel(&e.laddr, sizeof(e.laddr), head + nh + 24);
    } else {
        return;
    }
    if (reset_probe) {
        if (fl & 0x04) return;
        kind = (!has_sk && (fl & 0x12) == 0x02) ? K_NO_LISTENER : K_RST_SENT;
    }
    e.rport = ntohs(sp);
    e.lport = ntohs(dp);
    e.kind = kind;
    drop_emit(ctx, &e);
}

int trace_conn_request(struct pt_regs *ctx, void *rsk_ops, void *af_ops, struct sock *sk, struct sk_buff *skb) {
    u32 ab = 0, mab = 0;
    bpf_probe_read_kernel(&ab, sizeof(ab), &sk->sk_ack_backlog);
    bpf_probe_read_kernel(&mab, sizeof(mab), &sk->sk_max_ack_backlog);
    if (ab <= mab) return 0;
    drop_from_skb(ctx, skb, K_ACCEPTQ, 0, 1);
    return 0;
}

int trace_syn_recv_entry(struct pt_regs *ctx, struct sock *sk, struct sk_buff *skb, void *req) {
    u32 z = 0;
    u64 v = (u64)req;
    synrecv_req.update(&z, &v);
    return 0;
}

int trace_syn_recv_return(struct pt_regs *ctx) {
    u32 z = 0;
    u64 *p = synrecv_req.lookup(&z);
    if (p == 0) return 0;
    u64 req = *p;
    *p = 0;
    if (req == 0) return 0;
    if (PT_REGS_RC(ctx) != 0) return 0;
    drop_from_req(ctx, (void *)req, K_HS_FAILED);
    return 0;
}

int trace_send_reset(struct pt_regs *ctx, struct sock *sk, struct sk_buff *skb) {
    drop_from_skb(ctx, skb, K_RST_SENT, 1, sk != 0);
    return 0;
}

int trace_rtx_synack(struct pt_regs *ctx, struct sock *sk, void *req) {
    drop_from_req(ctx, req, K_SYNACK_RTX);
    return 0;
}
#endif

/* ---------------- Alan adi tahmini ---------------- */
int trace_getaddrinfo(struct pt_regs *ctx, const char __user *node) {
    if (node == NULL) return 0;
    struct host_event_t evt = {};
    evt.ts_us = bpf_ktime_get_ns() / 1000;
    evt.pid = bpf_get_current_pid_tgid() >> 32;
    evt.uid = bpf_get_current_uid_gid();
    evt.source = 1;
    bpf_probe_read_user_str(&evt.host, sizeof(evt.host), node);
    host_events.perf_submit(ctx, &evt, sizeof(evt));
    return 0;
}

int trace_ssl_ctrl(struct pt_regs *ctx, void *ssl, int cmd, long larg, const char __user *parg) {
    if (cmd != SSL_CTRL_SET_TLSEXT_HOSTNAME || larg != TLSEXT_NAMETYPE_host_name) return 0;
    if (parg == NULL) return 0;
    struct host_event_t evt = {};
    evt.ts_us = bpf_ktime_get_ns() / 1000;
    evt.pid = bpf_get_current_pid_tgid() >> 32;
    evt.uid = bpf_get_current_uid_gid();
    evt.source = 2;
    bpf_probe_read_user_str(&evt.host, sizeof(evt.host), parg);
    host_events.perf_submit(ctx, &evt, sizeof(evt));
    return 0;
}
"""

# --------------------------------------------------------------- yardimcilar
def ip4_to_str(addr):
    return socket.inet_ntop(socket.AF_INET, int(addr).to_bytes(4, byteorder=sys.byteorder))

def ip6_to_str(raw):
    try:
        try:
            buf = bytes(raw)
        except Exception:
            buf = int(raw).to_bytes(16, byteorder="big", signed=False)
        if len(buf) != 16:
            buf = buf[:16].ljust(16, b"\x00")
        return socket.inet_ntop(socket.AF_INET6, buf)
    except Exception:
        return ""

def get_username(uid):
    if uid is None:
        return ""
    name = _UID_CACHE.get(uid)
    if name is not None:
        return name
    try:
        name = sanitize(pwd.getpwuid(uid).pw_name)
    except Exception:
        name = str(uid)
    _UID_CACHE[uid] = name
    return name

def _ip_obj(ip):
    obj = ipaddress.ip_address(ip)
    if obj.version == 6 and obj.ipv4_mapped is not None:
        obj = obj.ipv4_mapped
    return obj

def is_loopback(ip):
    try:
        return _ip_obj(ip).is_loopback
    except Exception:
        return False

def is_unspecified(ip):
    try:
        return _ip_obj(ip).is_unspecified
    except Exception:
        return False

def is_private(ip):
    try:
        obj = _ip_obj(ip)
        if obj.is_unspecified:
            return False
        return obj.is_private or obj.is_link_local
    except Exception:
        return False

_SERVICES = {
    "tcp": {53: "dns", 853: "dot"},
    "udp": {53: "dns", 853: "doq", 5353: "mdns", 443: "quic"},
}

def service_guess(proto, port):
    return _SERVICES.get(proto, {}).get(port, "")

_ERR_NAMES = {
    errno.ECONNREFUSED: "refused",
    errno.ETIMEDOUT: "timeout",
    errno.ECONNRESET: "reset",
    errno.EHOSTUNREACH: "host_unreachable",
    errno.ENETUNREACH: "net_unreachable",
    errno.EPIPE: "broken_pipe",
    errno.ECONNABORTED: "aborted",
}

def close_reason(err, established):
    if err:
        return _ERR_NAMES.get(err, errno.errorcode.get(err, f"errno{err}").lower())
    return "" if established else "no_handshake"

# ------------------------------------------------------------- surec zenginlestirme
_CTR_PATTERNS = (
    ("docker", re.compile(r"docker[-/]([0-9a-f]{12,64})")),
    ("containerd", re.compile(r"cri-containerd[-/]([0-9a-f]{12,64})")),
    ("crio", re.compile(r"crio[-/]([0-9a-f]{12,64})")),
    ("podman", re.compile(r"libpod[-/]([0-9a-f]{12,64})")),
    ("lxc", re.compile(r"/lxc(?:\.payload\.|/)([^/]+)")),
)
DOCKER_ROOT = "/var/lib/docker/containers"
_CTR_LABELS = {}

def parse_cgroup(text):
    entries = []
    for line in text.splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3:
            entries.append(parts)
    chosen = None
    for parts in entries:
        if parts[1] == "":
            chosen = parts[2]
            break
    if chosen is None:
        for parts in entries:
            if "name=systemd" in parts[1].split(","):
                chosen = parts[2]
                break
    if chosen is None and entries:
        chosen = entries[0][2]
    path = chosen or ""
    runtime = cid = ""
    for rt, rx in _CTR_PATTERNS:
        m = rx.search(path)
        if m:
            runtime, cid = rt, m.group(1)
            break
    unit = ""
    if not runtime:
        for comp in reversed(path.split("/")):
            if comp.endswith((".service", ".scope")):
                unit = comp
                break
    return unit, runtime, cid

def container_label(runtime, cid):
    key = (runtime, cid)
    label = _CTR_LABELS.get(key)
    if label is not None:
        return label
    short = cid if runtime == "lxc" else cid[:12]
    label = f"{runtime}:{short}"
    if runtime == "docker":
        try:
            full = cid
            if len(cid) < 64:
                for d in os.listdir(DOCKER_ROOT):
                    if d.startswith(cid):
                        full = d
                        break
            with open(os.path.join(DOCKER_ROOT, full, "config.v2.json"), "r", encoding="utf-8") as f:
                name = str(json.load(f).get("Name", "")).lstrip("/")
                if name:
                    label = f"docker:{name}"
        except Exception:
            pass
    _CTR_LABELS[key] = label
    return label

def read_proc_info(pid):
    info = {"ppid": None, "comm": "", "exe": "", "unit": "", "container": "", "cmdline": ""}
    base = f"/proc/{pid}"
    if ENRICH:
        try:
            with open(f"{base}/stat", "rb") as f:
                data = f.read().decode(errors="replace")
            lp, rp = data.find("("), data.rfind(")")
            info["comm"] = sanitize(data[lp + 1:rp])
            info["ppid"] = int(data[rp + 2:].split()[1])
        except (OSError, ValueError, IndexError):
            return None
        try:
            info["exe"] = sanitize(os.readlink(f"{base}/exe"))
        except OSError:
            pass
        try:
            with open(f"{base}/cgroup", "r", encoding="utf-8", errors="replace") as f:
                unit, runtime, cid = parse_cgroup(f.read())
                info["unit"] = sanitize(unit)
                if runtime:
                    info["container"] = sanitize(container_label(runtime, cid))
        except OSError:
            pass
    
    # cmdline okuma islemi ENRICH'ten bagimsiz olarak yapilmalidir
    if not ARGS.no_cmd:
        try:
            with open(f"{base}/cmdline", "rb") as f:
                info["cmdline"] = sanitize(f.read(8192).replace(b"\x00", b" ").decode(errors="replace").strip())
        except OSError:
            pass
    return info

PROC_CACHE = {}
PROC_TTL = 10.0
PROC_KEEP = 300.0
PROC_MAX = 4096
_PROC_GC_LAST = 0.0

def _prune_proc_cache(now):
    global _PROC_GC_LAST
    if now - _PROC_GC_LAST < 5.0 and len(PROC_CACHE) <= PROC_MAX:
        return
    _PROC_GC_LAST = now
    for pid in [p for p, (t, _) in PROC_CACHE.items() if now - t > PROC_KEEP]:
        PROC_CACHE.pop(pid, None)
    if len(PROC_CACHE) > PROC_MAX:
        excess = len(PROC_CACHE) - PROC_MAX + 512
        for pid, _ in sorted(PROC_CACHE.items(), key=lambda kv: kv[1][0])[:excess]:
            PROC_CACHE.pop(pid, None)

def get_proc_info(pid):
    if not pid:
        return {}
    now = time.monotonic()
    ent = PROC_CACHE.get(pid)
    if ent is not None and now - ent[0] < PROC_TTL:
        return ent[1]
    info = read_proc_info(pid)
    ex = EXEC_CACHE.get(pid)
    if info is None:
        if ent is not None:
            return ent[1]
        return dict(ex[1]) if ex is not None else {}
    if ex is not None:
        for k in ("exe", "cmdline", "ppid", "unit", "container"):
            if not info.get(k) and ex[1].get(k):
                info[k] = ex[1][k]
        if not info.get("comm"):
            info["comm"] = ex[1].get("comm", "")
    PROC_CACHE[pid] = (now, info)
    _prune_proc_cache(now)
    return info

# ------------------------------------------------------------- alan adi tahmini
DNS_MAP_TTL = 300.0
DNS_MAP_MAX = 50000
HOST_BY_IP = OrderedDict()
HOST_BY_PID_IP = OrderedDict()
SNI_BY_PID_IP = OrderedDict()

def cleanup_host_cache():
    global _HOST_GC_LAST
    now = time.time()
    if now - _HOST_GC_LAST < 1.0:
        return
    _HOST_GC_LAST = now
    for pid in [p for p, v in HOST_CACHE.items() if now - v["ts"] > HOST_TTL * 3]:
        HOST_CACHE.pop(pid, None)
    if len(HOST_CACHE) > 10000:
        for pid, _ in sorted(HOST_CACHE.items(), key=lambda kv: kv[1]["ts"])[:2000]:
            HOST_CACHE.pop(pid, None)
    for od in (HOST_BY_IP, HOST_BY_PID_IP, SNI_BY_PID_IP):
        while od and (len(od) > DNS_MAP_MAX or now - next(iter(od.values()))[1] > DNS_MAP_TTL):
            od.popitem(last=False)

def remember_host(pid, host, source, ts_s):
    if not ENABLE_HOST_ENRICHMENT:
        return
    host = (host or "").strip()
    if not _HOST_RE.fullmatch(host):
        return
    HOST_CACHE[pid] = {"host": host, "source": source, "ts": ts_s}

def remember_dns_answer(pid, ip, name, ts_s):
    if not ENABLE_HOST_ENRICHMENT or not _HOST_RE.fullmatch(name or ""):
        return
    HOST_BY_IP[ip] = (name, ts_s)
    HOST_BY_IP.move_to_end(ip)
    if pid:
        HOST_BY_PID_IP[(pid, ip)] = (name, ts_s)
        HOST_BY_PID_IP.move_to_end((pid, ip))

def remember_sni(pid, ip, name, ts_s):
    if not ENABLE_HOST_ENRICHMENT or not _HOST_RE.fullmatch(name or ""):
        return
    SNI_BY_PID_IP[(pid, ip)] = (name, ts_s)
    SNI_BY_PID_IP.move_to_end((pid, ip))

def resolve_host(pid, rip, now_s):
    if not ENABLE_HOST_ENRICHMENT:
        return None, None
    cleanup_host_cache()
    item = HOST_CACHE.get(pid)
    fresh = item is not None and now_s - item["ts"] <= HOST_TTL
    if fresh and item["source"] == "sni":
        return item["host"], "sni"
    e = SNI_BY_PID_IP.get((pid, rip))
    if e is not None and now_s - e[1] <= DNS_MAP_TTL:
        return e[0], "sni-pkt"
    e = HOST_BY_PID_IP.get((pid, rip))
    if e is not None and now_s - e[1] <= DNS_MAP_TTL:
        return e[0], "dns-resp"
    if fresh:
        return item["host"], item["source"]
    e = HOST_BY_IP.get(rip)
    if e is not None and now_s - e[1] <= DNS_MAP_TTL:
        return e[0], "dns-ip"
    return None, None

# ===================================================================== v9: ANALITIK MODULLER
# Bu blok saf Python'dur (BPF/root gerektirmez) ve birim testleriyle dogrulanir.

def shannon(s):
    if not s:
        return 0.0
    n = len(s)
    cnt = {}
    for ch in s:
        cnt[ch] = cnt.get(ch, 0) + 1
    return -sum((c / n) * math.log2(c / n) for c in cnt.values())

_SLD = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go"}

def registered_domain(name):
    labels = [x for x in (name or "").lower().strip(".").split(".") if x]
    if len(labels) <= 2:
        return ".".join(labels)
    if len(labels[-1]) == 2 and labels[-2] in _SLD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])

ALERT_EVENTS = {"new_peer", "beacon"}

def is_alert(rec):
    return bool(rec.get("alert")) or rec.get("event") in ALERT_EVENTS

# ------------------------------------------------------------- exec onbellegi
EXEC_CACHE = OrderedDict()
EXEC_MAX = 16384
EXEC_TTL = 900.0

def exec_remember(pid, info, now=None):
    now = time.monotonic() if now is None else now
    EXEC_CACHE[pid] = (now, info)
    EXEC_CACHE.move_to_end(pid)
    while len(EXEC_CACHE) > EXEC_MAX:
        EXEC_CACHE.popitem(last=False)
    PROC_CACHE.pop(pid, None)

def exec_prune(now=None):
    now = time.monotonic() if now is None else now
    while EXEC_CACHE:
        _pid, (t, _info) = next(iter(EXEC_CACHE.items()))
        if now - t <= EXEC_TTL:
            break
        EXEC_CACHE.popitem(last=False)

# ------------------------------------------------------------- arayuz adi / netns
IF_BY_IP = {}

def parse_ip_addr_output(text):
    m = {}
    for ln in (text or "").splitlines():
        parts = ln.split()
        if len(parts) >= 4 and parts[2] in ("inet", "inet6"):
            try:
                m[str(ipaddress.ip_address(parts[3].split("/")[0]))] = parts[1].rstrip(":")
            except ValueError:
                pass
    return m

def refresh_if_map():
    global IF_BY_IP
    exe = shutil.which("ip")
    if not exe:
        return
    try:
        out = subprocess.run([exe, "-o", "addr", "show"], capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return
    IF_BY_IP = parse_ip_addr_output(out)

def _read_netns():
    try:
        return os.stat("/proc/self/ns/net").st_ino
    except OSError:
        return 0

HOST_NETNS = _read_netns()

# ------------------------------------------------------------- baseline (ilk kez gorulen)
class Baseline:
    """N gun normal davranisi ogrenir; sonrasinda gorulmemis anahtar icin 'new' doner."""

    def __init__(self, path, learn_days=7.0, max_entries=200000, now=None):
        self.path = path
        self.learn_days = float(learn_days)
        self.max = int(max_entries)
        self.seen = OrderedDict()
        self.created = None
        self.learn_until = None
        self.dirty = False
        self._load(time.time() if now is None else now)

    def _fresh(self, now):
        self.created = now
        self.learn_until = now + self.learn_days * 86400.0
        self.dirty = True

    def _load(self, now):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            self.created = float(d.get("created", now))
            self.learn_until = float(d.get("learn_until", now))
            for k, ts in (d.get("seen") or {}).items():
                self.seen[str(k)] = float(ts)
        except FileNotFoundError:
            self._fresh(now)
        except (OSError, ValueError, TypeError, AttributeError) as e:
            warn(f"baseline okunamadi ({e}); sifirdan basliyor.")
            self.seen.clear()
            self._fresh(now)

    def learning(self, now=None):
        now = time.time() if now is None else now
        return now < self.learn_until

    def observe(self, keys, now=None):
        now = time.time() if now is None else now
        known = any(k in self.seen for k in keys)
        for k in keys:
            if k not in self.seen:
                self.seen[k] = now
                self.dirty = True
        while len(self.seen) > self.max:
            self.seen.popitem(last=False)
        if known:
            return "known"
        return "learning" if now < self.learn_until else "new"

    def save(self):
        if not self.dirty:
            return
        try:
            d = os.path.dirname(self.path) or "."
            os.makedirs(d, exist_ok=True)
            tmp = self.path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"created": self.created, "learn_until": self.learn_until,
                           "seen": dict(self.seen)}, f, ensure_ascii=False, separators=(",", ":"))
            os.replace(tmp, self.path)
            self.dirty = False
        except OSError as e:
            warn(f"baseline yazilamadi: {e}")

def baseline_keys(kind, comm, host, ip, port, proto):
    keys = []
    if host:
        keys.append(f"{kind}\t{comm}\t{host}\t{port}\t{proto}")
    keys.append(f"{kind}\t{comm}\t{ip}\t{port}\t{proto}")
    return keys

# ------------------------------------------------------------- beaconing
class BeaconTracker:
    """Ayni (surec, hedef, port) icin duzenli araliklari (medyan + MAD) tespit eder."""

    def __init__(self, min_events=8, max_jitter=0.15, min_interval=5.0, max_interval=3600.0,
                 cooldown=3600.0, max_keys=20000, window=64):
        self.min_events = max(int(min_events), 4)
        self.max_jitter = float(max_jitter)
        self.min_interval = min_interval
        self.max_interval = max_interval
        self.cooldown = cooldown
        self.max_keys = max_keys
        self.window = window
        self.keys = OrderedDict()

    def observe(self, key, now):
        ent = self.keys.get(key)
        if ent is None:
            ent = {"ts": deque(maxlen=self.window), "alerted": None}
            self.keys[key] = ent
            while len(self.keys) > self.max_keys:
                self.keys.popitem(last=False)
        self.keys.move_to_end(key)
        ts = ent["ts"]
        ts.append(now)
        if len(ts) < self.min_events:
            return None
        if ent["alerted"] is not None and now - ent["alerted"] < self.cooldown:
            return None
        pts = list(ts)
        ds = [b - a for a, b in zip(pts, pts[1:])]
        med = statistics.median(ds)
        if med < self.min_interval or med > self.max_interval:
            return None
        mad = statistics.median([abs(d - med) for d in ds])
        jitter = 1.4826 * mad / med
        if jitter > self.max_jitter:
            return None
        ent["alerted"] = now
        return {"interval_s": round(med, 2), "jitter": round(jitter, 4), "count": len(pts)}

    def gc(self, now):
        for k in [k for k, e in self.keys.items()
                  if e["ts"] and now - e["ts"][-1] > self.max_interval * 3]:
            self.keys.pop(k, None)

# ------------------------------------------------------------- IOC
_DOMAIN_RE = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+")

class IOCSet:
    def __init__(self):
        self.ips = set()
        self.nets = []
        self.domains = set()

    @property
    def count(self):
        return len(self.ips) + len(self.nets) + len(self.domains)

    def add_line(self, line):
        s = line.split("#", 1)[0].strip()
        if not s:
            return True
        try:
            net = ipaddress.ip_network(s, strict=False)
            if net.num_addresses == 1:
                self.ips.add(str(net.network_address))
            else:
                self.nets.append(net)
            return True
        except ValueError:
            pass
        d = s.lower().lstrip("*.").lstrip(".").rstrip(".")
        if _DOMAIN_RE.fullmatch(d):
            self.domains.add(d)
            return True
        return False

    @classmethod
    def load(cls, path):
        obj = cls()
        bad = 0
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for ln in f:
                if not obj.add_line(ln):
                    bad += 1
        if bad:
            warn(f"IOC dosyasinda {bad} gecersiz satir atlandi: {path}")
        return obj

    def check_ip(self, ip):
        try:
            obj = _ip_obj(ip)
        except ValueError:
            return ""
        s = str(obj)
        if s in self.ips:
            return s
        for n in self.nets:
            if obj.version == n.version and obj in n:
                return str(n)
        return ""

    def check_host(self, host):
        labels = (host or "").lower().strip(".").split(".")
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            if cand in self.domains:
                return cand
        return ""

def ioc_check(rec):
    s = IOCS
    if s is None or not s.count:
        return ""
    ip = rec.get("remote_ip")
    if ip and ip not in ("0.0.0.0", "::"):
        h = s.check_ip(ip)
        if h:
            return f"ip:{h}"
    for fld in ("host_guess", "dns_name", "tls_sni"):
        v = rec.get(fld)
        if v:
            h = s.check_host(v)
            if h:
                return f"domain:{h}"
    for a in rec.get("dns_answers") or []:
        if not isinstance(a, str):
            continue
        if a.startswith("CNAME:"):
            h = s.check_host(a[6:])
            if h:
                return f"domain:{h}"
        else:
            h = s.check_ip(a)
            if h:
                return f"dns-answer:{h}"
    return ""

# ------------------------------------------------------------- GeoIP / ASN (opsiyonel)
class GeoLookup:
    def __init__(self, city_path=None, asn_path=None, readers=None):
        self.city = self.asn = None
        self.cache = OrderedDict()
        if readers is not None:
            self.city, self.asn = readers
            return
        if not (city_path or asn_path):
            return
        try:
            import maxminddb
        except ImportError:
            warn("maxminddb modulu yok (pip install maxminddb); GeoIP/ASN kapali.")
            return
        for attr, path in (("city", city_path), ("asn", asn_path)):
            if path:
                try:
                    setattr(self, attr, maxminddb.open_database(path))
                except Exception as e:
                    warn(f"GeoIP veritabani acilamadi ({path}): {e}")

    @property
    def enabled(self):
        return self.city is not None or self.asn is not None

    def lookup(self, ip):
        hit = self.cache.get(ip)
        if hit is not None:
            self.cache.move_to_end(ip)
            return hit
        out = {}
        try:
            obj = _ip_obj(ip)
            if obj.is_private or obj.is_loopback or obj.is_link_local or obj.is_unspecified or obj.is_multicast:
                return out
        except ValueError:
            return out
        try:
            if self.city is not None:
                r = self.city.get(ip) or {}
                cc = (r.get("country") or {}).get("iso_code")
                if cc:
                    out["geo_cc"] = cc
            if self.asn is not None:
                r = self.asn.get(ip) or {}
                if r.get("autonomous_system_number"):
                    out["asn"] = r["autonomous_system_number"]
                if r.get("autonomous_system_organization"):
                    out["asn_org"] = sanitize(r["autonomous_system_organization"])
        except Exception:
            out = {}
        self.cache[ip] = out
        while len(self.cache) > 4096:
            self.cache.popitem(last=False)
        return out

def geo_enrich(rec):
    if GEO is None or not GEO.enabled:
        return
    ip = rec.get("remote_ip")
    if ip:
        rec.update(GEO.lookup(ip))

# ------------------------------------------------------------- DNS anomali sezgisi
DNS_DEFAULT_ALLOW = ("in-addr.arpa", "ip6.arpa", "local", "home.arpa", "localhost",
                     "amazonaws.com", "cloudfront.net", "akamaiedge.net", "googleusercontent.com",
                     "googlevideo.com")
DNS_STRONG = {"many_subdomains", "null_type", "txt_burst", "nxdomain_burst", "high_rate"}

class DnsAnomaly:
    def __init__(self, allow=(), long_label=50, long_name=120, ent_min_len=20, ent_thresh=3.6,
                 sub_thresh=40, rate_thresh=100, txt_thresh=10, nx_thresh=20,
                 win=60.0, sub_win=300.0, max_domains=5000):
        self.allow = tuple(a.lower().lstrip(".") for a in allow) + DNS_DEFAULT_ALLOW
        self.long_label, self.long_name = long_label, long_name
        self.ent_min_len, self.ent_thresh = ent_min_len, ent_thresh
        self.sub_thresh, self.rate_thresh = sub_thresh, rate_thresh
        self.txt_thresh, self.nx_thresh = txt_thresh, nx_thresh
        self.win, self.sub_win, self.max_domains = win, sub_win, max_domains
        self.rate = {}
        self.txt = {}
        self.nx = {}
        self.subs = {}

    def allowed(self, n):
        return any(n == a or n.endswith("." + a) for a in self.allow)

    @staticmethod
    def _bump(table, key, now, win):
        dq = table.get(key)
        if dq is None:
            dq = table[key] = deque()
        dq.append(now)
        while dq and now - dq[0] > win:
            dq.popleft()
        return len(dq)

    def check(self, name, qtype, rcode, who, now):
        n = (name or "").strip(".").lower()
        if not n or n == "." or self.allowed(n):
            return []
        labels = n.split(".")
        dom = registered_domain(n)
        flags = []
        longest = max(labels, key=len)
        if len(longest) >= self.long_label:
            flags.append("long_label")
        if len(n) >= self.long_name:
            flags.append("long_name")
        if len(longest) >= self.ent_min_len and shannon(longest) >= self.ent_thresh:
            flags.append("entropy")
        if qtype in ("NULL", "TYPE10"):
            flags.append("null_type")
        if self._bump(self.rate, dom, now, self.win) >= self.rate_thresh:
            flags.append("high_rate")
        if qtype == "TXT" and self._bump(self.txt, dom, now, self.win) >= self.txt_thresh:
            flags.append("txt_burst")
        if rcode == "NXDOMAIN" and self._bump(self.nx, who, now, self.win) >= self.nx_thresh:
            flags.append("nxdomain_burst")
        sub = n[:-len(dom)].rstrip(".") if n.endswith(dom) else ""
        if sub:
            od = self.subs.get(dom)
            if od is None:
                od = self.subs[dom] = OrderedDict()
            od[sub] = now
            od.move_to_end(sub)
            while od and now - next(iter(od.values())) > self.sub_win:
                od.popitem(last=False)
            if len(od) >= self.sub_thresh:
                flags.append("many_subdomains")
        return flags

    def gc(self, now):
        for table, win in ((self.rate, self.win), (self.txt, self.win), (self.nx, self.win)):
            for k in [k for k, dq in table.items() if not dq or now - dq[-1] > win]:
                table.pop(k, None)
        for k in [k for k, od in self.subs.items()
                  if not od or now - next(reversed(od.values())) > self.sub_win]:
            self.subs.pop(k, None)
        for table in (self.rate, self.txt, self.nx, self.subs):
            while len(table) > self.max_domains:
                table.pop(next(iter(table)))

def dns_is_alert(flags):
    return bool(set(flags) & DNS_STRONG) or len(flags) >= 2

# ------------------------------------------------------------- TLS ClientHello / JA3 / JA4
def _is_grease(v):
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)

class _Trunc(Exception):
    pass

def parse_client_hello(data):
    """TLS kaydinin (icerik tipi 0x16) basindan ClientHello ayristirir; kesik olabilir."""
    n = len(data)
    if n < 6 or data[0] != 0x16 or data[1] != 3 or data[5] != 1:
        return None
    rec_len = int.from_bytes(data[3:5], "big")
    d = data[5:5 + rec_len]
    out = {"version": 0, "ciphers": [], "exts": [], "groups": [], "pformats": [], "sigalgs": [],
           "alpn": [], "sup_versions": [], "sni": None, "truncated": rec_len > n - 5}
    if len(d) < 4:
        return None
    hs_len = int.from_bytes(d[1:4], "big")
    if len(d) < 4 + hs_len:
        out["truncated"] = True
    pos = [4]

    def take(k):
        if pos[0] + k > len(d):
            raise _Trunc()
        v = d[pos[0]:pos[0] + k]
        pos[0] += k
        return v

    try:
        out["version"] = int.from_bytes(take(2), "big")
        take(32)
        take(take(1)[0])
        cs = take(int.from_bytes(take(2), "big"))
        out["ciphers"] = [int.from_bytes(cs[i:i + 2], "big") for i in range(0, len(cs) - 1, 2)]
        take(take(1)[0])
        ext_total = int.from_bytes(take(2), "big")
        end = min(pos[0] + ext_total, len(d))
        while pos[0] + 4 <= end:
            etype = int.from_bytes(take(2), "big")
            elen = int.from_bytes(take(2), "big")
            body = d[pos[0]:min(pos[0] + elen, end)]
            full = len(body) == elen
            pos[0] += elen
            out["exts"].append(etype)
            if not full:
                out["truncated"] = True
                if etype != 0:
                    break
            if etype == 0 and len(body) >= 5:
                nl = int.from_bytes(body[3:5], "big")
                name = body[5:5 + nl].decode("ascii", "ignore")
                if body[2] == 0 and _HOST_RE.fullmatch(name or ""):
                    out["sni"] = sanitize(name.lower())
            elif etype == 10 and full and len(body) >= 2:
                out["groups"] = [int.from_bytes(body[i:i + 2], "big") for i in range(2, len(body) - 1, 2)]
            elif etype == 11 and full and len(body) >= 1:
                out["pformats"] = list(body[1:1 + body[0]])
            elif etype == 13 and full and len(body) >= 2:
                out["sigalgs"] = [int.from_bytes(body[i:i + 2], "big") for i in range(2, len(body) - 1, 2)]
            elif etype == 16 and full and len(body) >= 2:
                i = 2
                while i < len(body):
                    ln = body[i]
                    out["alpn"].append(body[i + 1:i + 1 + ln].decode("latin-1"))
                    i += 1 + ln
            elif etype == 43 and full and len(body) >= 1:
                out["sup_versions"] = [int.from_bytes(body[i:i + 2], "big") for i in range(1, len(body) - 1, 2)]
    except _Trunc:
        out["truncated"] = True
    if not out["ciphers"]:
        return None
    return out

def ja3(h):
    if h is None or h["truncated"]:
        return None
    f = lambda xs: "-".join(str(x) for x in xs if not _is_grease(x))
    s = f"{h['version']},{f(h['ciphers'])},{f(h['exts'])},{f(h['groups'])},{'-'.join(str(x) for x in h['pformats'])}"
    return hashlib.md5(s.encode()).hexdigest()

def ja4(h):
    if h is None or h["truncated"] or not h["ciphers"]:
        return None
    ciphers = [c for c in h["ciphers"] if not _is_grease(c)]
    exts = [e for e in h["exts"] if not _is_grease(e)]
    sv = [v for v in h["sup_versions"] if not _is_grease(v)]
    ver = max(sv) if sv else h["version"]
    vs = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2"}.get(ver, "00")
    ac = "00"
    if h["alpn"] and h["alpn"][0]:
        a = h["alpn"][0].encode("latin-1", "replace")
        if chr(a[0]).isalnum() and chr(a[-1]).isalnum():
            ac = chr(a[0]) + chr(a[-1])
        else:
            ac = f"{a[0]:02x}"[0] + f"{a[-1]:02x}"[-1]
    part_a = f"t{vs}{'d' if 0 in h['exts'] else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{ac}"
    sha = lambda s: hashlib.sha256(s.encode()).hexdigest()[:12]
    part_b = sha(",".join(f"{c:04x}" for c in sorted(ciphers))) if ciphers else "000000000000"
    hx = sorted(e for e in exts if e not in (0, 16))
    s = ",".join(f"{e:04x}" for e in hx)
    if h["sigalgs"]:
        s += "_" + ",".join(f"{x:04x}" for x in h["sigalgs"])
    part_c = sha(s) if hx else "000000000000"
    return f"{part_a}_{part_b}_{part_c}"

# ------------------------------------------------------------- paket ayristirma (TCP / ICMP)
def parse_ip_tcp(pkt):
    n = len(pkt)
    if n < 20:
        return None
    ver = pkt[0] >> 4
    if ver == 4:
        ihl = (pkt[0] & 0x0F) * 4
        if ihl < 20 or n < ihl + 20 or pkt[9] != 6:
            return None
        if struct.unpack("!H", pkt[6:8])[0] & 0x1FFF:
            return None
        tot = struct.unpack("!H", pkt[2:4])[0]
        src, dst, seg = pkt[12:16], pkt[16:20], pkt[ihl:min(tot, n) if tot >= ihl else n]
    elif ver == 6:
        if n < 60 or pkt[6] != 6:
            return None
        plen = struct.unpack("!H", pkt[4:6])[0]
        src, dst, seg = _norm_addr(pkt[8:24]), _norm_addr(pkt[24:40]), pkt[40:40 + plen]
    else:
        return None
    if len(seg) < 20:
        return None
    sport, dport = struct.unpack("!HH", seg[:4])
    doff = (seg[12] >> 4) * 4
    if doff < 20 or doff > len(seg):
        return None
    return {"src": src, "dst": dst, "sport": sport, "dport": dport, "payload": seg[doff:]}

ICMP_TYPES = {8: "echo-request", 0: "echo-reply", 128: "echo-request", 129: "echo-reply"}

def parse_icmp(pkt):
    n = len(pkt)
    if n < 28:
        return None
    ver = pkt[0] >> 4
    if ver == 4:
        ihl = (pkt[0] & 0x0F) * 4
        if ihl < 20 or n < ihl + 8 or pkt[9] != 1:
            return None
        if struct.unpack("!H", pkt[6:8])[0] & 0x1FFF:
            return None
        tot = struct.unpack("!H", pkt[2:4])[0]
        src, dst, off, end = pkt[12:16], pkt[16:20], ihl, min(tot, n) if tot >= ihl + 8 else n
    elif ver == 6:
        if n < 48 or pkt[6] != 58:
            return None
        plen = struct.unpack("!H", pkt[4:6])[0]
        src, dst, off, end = _norm_addr(pkt[8:24]), _norm_addr(pkt[24:40]), 40, min(40 + plen, n)
    else:
        return None
    typ, code, _ck, ident, seq = struct.unpack("!BBHHH", pkt[off:off + 8])
    return {"src": src, "dst": dst, "type": typ, "code": code, "id": ident, "seq": seq,
            "plen": max(end - off - 8, 0), "payload": pkt[off + 8:end]}

class IcmpTracker:
    def __init__(self, window=10.0, big=128, rate=50, max_keys=5000):
        self.window, self.big, self.rate, self.max_keys = window, big, rate, max_keys
        self.d = OrderedDict()

    def observe(self, key, plen, now):
        ent = self.d.get(key)
        if ent is None or now - ent["t0"] >= self.window:
            carry = ent["unrep"] if ent else 0
            ent = {"t0": now, "n": 1, "unrep": 0, "big": plen >= self.big, "rate": False}
            self.d[key] = ent
            self.d.move_to_end(key)
            while len(self.d) > self.max_keys:
                self.d.popitem(last=False)
            return True, carry + 1, (["large_payload"] if ent["big"] else [])
        ent["n"] += 1
        flags = []
        if plen >= self.big and not ent["big"]:
            ent["big"] = True
            flags.append("large_payload")
        if ent["n"] >= self.rate and not ent["rate"]:
            ent["rate"] = True
            flags.append("high_rate")
        if flags:
            cnt = ent["unrep"] + 1
            ent["unrep"] = 0
            return True, cnt, flags
        ent["unrep"] += 1
        return False, 0, []

# ------------------------------------------------------------- klasik BPF (cBPF) filtreleri
_LDB_IND, _ALU_RSH_K, _ALU_MUL_K, _ALU_ADD_X, _TAX = 0x50, 0x74, 0x24, 0x0C, 0x07

def cbpf_assemble(prog):
    labels, insns = {}, []
    for item in prog:
        if isinstance(item, str):
            labels[item] = len(insns)
        else:
            insns.append(item)
    out = []
    for i, (op, jt, jf, k) in enumerate(insns):
        jt = labels[jt] - i - 1 if isinstance(jt, str) else jt
        jf = labels[jf] - i - 1 if isinstance(jf, str) else jf
        if not (0 <= jt <= 255 and 0 <= jf <= 255):
            raise ValueError("cBPF atlama araligi asildi")
        out.append((op, jt, jf, k))
    return out

def tls_bpf_program(ports):
    ports = list(ports)
    p = [(_LDB_ABS, 0, 0, 0), (_AND_K, 0, 0, 0xF0), (_JEQ_K, "v4", "chk6", 0x40),
         "v4", (_LDB_ABS, 0, 0, 9), (_JEQ_K, "v4a", "rej", 6),
         "v4a", (_LDH_ABS, 0, 0, 6), (_JSET_K, "rej", "v4b", 0x1FFF),
         "v4b", (_LDXB_MSH, 0, 0, 0), (_LDH_IND, 0, 0, 2)]
    for i, port in enumerate(ports):
        last = i == len(ports) - 1
        p.append((_JEQ_K, "v4c", "rej" if last else f"p4_{i + 1}", port))
        if not last:
            p.append(f"p4_{i + 1}")
    p += ["v4c", (_LDB_IND, 0, 0, 12), (_ALU_RSH_K, 0, 0, 4), (_ALU_MUL_K, 0, 0, 4),
          (_ALU_ADD_X, 0, 0, 0), (_TAX, 0, 0, 0), (_LDB_IND, 0, 0, 0), (_JEQ_K, "v4d", "rej", 0x16),
          "v4d", (_LDB_IND, 0, 0, 5), (_JEQ_K, "acc", "rej", 0x01),
          "chk6", (_JEQ_K, "v6", "rej", 0x60),
          "v6", (_LDB_ABS, 0, 0, 6), (_JEQ_K, "v6a", "rej", 6),
          "v6a", (_LDH_ABS, 0, 0, 42)]
    for i, port in enumerate(ports):
        last = i == len(ports) - 1
        p.append((_JEQ_K, "v6c", "rej" if last else f"p6_{i + 1}", port))
        if not last:
            p.append(f"p6_{i + 1}")
    p += ["v6c", (_LDB_ABS, 0, 0, 52), (_ALU_RSH_K, 0, 0, 4), (_ALU_MUL_K, 0, 0, 4), (_TAX, 0, 0, 0),
          (_LDB_IND, 0, 0, 40), (_JEQ_K, "v6d", "rej", 0x16),
          "v6d", (_LDB_IND, 0, 0, 45), (_JEQ_K, "acc", "rej", 0x01),
          "acc", (_RET_K, 0, 0, 0x40000),
          "rej", (_RET_K, 0, 0, 0)]
    return cbpf_assemble(p)

def icmp_bpf_program():
    p = [(_LDB_ABS, 0, 0, 0), (_AND_K, 0, 0, 0xF0), (_JEQ_K, "v4", "chk6", 0x40),
         "v4", (_LDB_ABS, 0, 0, 9), (_JEQ_K, "v4a", "rej", 1),
         "v4a", (_LDH_ABS, 0, 0, 6), (_JSET_K, "rej", "v4b", 0x1FFF),
         "v4b", (_LDXB_MSH, 0, 0, 0), (_LDB_IND, 0, 0, 0), (_JEQ_K, "acc", "v4c", 8),
         "v4c", (_JEQ_K, "acc", "rej", 0),
         "chk6", (_JEQ_K, "v6", "rej", 0x60),
         "v6", (_LDB_ABS, 0, 0, 6), (_JEQ_K, "v6a", "rej", 58),
         "v6a", (_LDB_ABS, 0, 0, 40), (_JEQ_K, "acc", "v6b", 128),
         "v6b", (_JEQ_K, "acc", "rej", 129),
         "acc", (_RET_K, 0, 0, 0x40000),
         "rej", (_RET_K, 0, 0, 0)]
    return cbpf_assemble(p)

def open_packet_socket(insns):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003))
    try:
        arr = (SockFilter * len(insns))(*[SockFilter(*i) for i in insns])
        s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, bytes(SockFprog(len(insns), arr)))
        for opt in (SO_RCVBUFFORCE, socket.SO_RCVBUF):
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, 4 * 1024 * 1024)
                break
            except OSError:
                continue
        try:
            s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS_OPT, 1)
        except OSError:
            pass
        s.setblocking(False)
    except Exception:
        s.close()
        raise
    return s

# ------------------------------------------------------------- cikti hedefleri (sink)
SINKS = []
STATS = {"events": defaultdict(int), "alerts": defaultdict(int), "sink_errors": 0}
SHED = {}

class WebhookSink(threading.Thread):
    def __init__(self, url, headers=None, all_events=False, batch=50, interval=2.0, maxq=5000,
                 timeout=5.0, opener=None, suppress_s=30.0):
        super().__init__(daemon=True, name="sniper-webhook")
        u = urllib.parse.urlparse(url)
        if u.scheme not in ("http", "https") or not u.netloc:
            raise ValueError(f"gecersiz webhook URL: {url!r}")
        self.url, self.headers = url, dict(headers or {})
        for k, v in self.headers.items():
            if any(c in k + v for c in "\r\n"):
                raise ValueError("webhook basligi satir sonu iceremez")
        self.all, self.batch, self.interval, self.timeout = all_events, batch, interval, timeout
        self.opener = opener or urllib.request.urlopen
        self.q = queue.Queue(maxq)
        self.sent = self.failed = self.dropped = self.suppressed = 0
        self.suppress_s = suppress_s
        self._recent = {}
        self._halt = threading.Event()

    def wants(self, rec):
        return self.all or is_alert(rec)

    def send(self, direction, rec):
        if not self.wants(rec):
            return
        now = time.monotonic()
        key = (rec.get("event"), rec.get("comm"), rec.get("remote_ip"), rec.get("dns_suspect"),
               rec.get("ioc"), rec.get("reason"), registered_domain(rec.get("dns_name") or rec.get("tls_sni") or ""))
        last = self._recent.get(key)
        if last is not None and now - last < self.suppress_s:
            self.suppressed += 1
            return
        self._recent[key] = now
        if len(self._recent) > 5000:
            for k in [k for k, t in self._recent.items() if now - t > self.suppress_s]:
                self._recent.pop(k, None)
        item = dict(rec)
        item["direction"] = direction
        if ARGS.no_cmd:
            item.pop("cmdline", None)
        try:
            self.q.put_nowait(item)
        except queue.Full:
            self.dropped += 1

    def _post(self, items):
        data = json.dumps(items, ensure_ascii=False).encode("utf-8")
        hdr = {"Content-Type": "application/json"}
        hdr.update(self.headers)
        for attempt in range(3):
            try:
                req = urllib.request.Request(self.url, data=data, headers=hdr, method="POST")
                with self.opener(req, timeout=self.timeout) as r:
                    r.read()
                self.sent += len(items)
                return True
            except Exception:
                time.sleep(0.5 * (attempt + 1))
        self.failed += len(items)
        return False

    def _drain(self, limit):
        items = []
        try:
            while len(items) < limit:
                items.append(self.q.get(timeout=self.interval if not items else 0.0))
        except queue.Empty:
            pass
        return items

    def run(self):
        while not self._halt.is_set():
            items = self._drain(self.batch)
            if items:
                self._post(items)
        items = self._drain(10 ** 6)
        if items:
            self._post(items)

    def close(self):
        self._halt.set()
        self.join(timeout=10)

def make_syslog_sink(addr):
    if addr.startswith("/"):
        handler = logging.handlers.SysLogHandler(address=addr)
    else:
        host, _, port = addr.rpartition(":")
        handler = logging.handlers.SysLogHandler(address=(host or "127.0.0.1", int(port or 514)))
    handler.ident = "sniper: "
    lg = logging.getLogger("sniper.syslog")
    lg.setLevel(logging.INFO)
    lg.propagate = False
    lg.addHandler(handler)

    def sink(direction, rec):
        d = dict(rec)
        d["direction"] = direction
        if ARGS.no_cmd:
            d.pop("cmdline", None)
        msg = json.dumps(d, ensure_ascii=False, separators=(",", ":"))[:4000]
        (lg.warning if is_alert(rec) else lg.info)(msg)
    return sink

def make_journald_sink():
    try:
        from systemd import journal
    except ImportError:
        warn("systemd.journal modulu yok (python3-systemd); --journald atlandi. --syslog /dev/log kullanabilirsiniz.")
        return None

    def sink(direction, rec):
        journal.send(f"{rec.get('event')} {rec.get('comm', '-')} {rec.get('remote_ip', '')}:{rec.get('remote_port', '')}",
                     SYSLOG_IDENTIFIER="sniper", PRIORITY=4 if is_alert(rec) else 6,
                     SNIPER_EVENT=str(rec.get("event")), SNIPER_DIRECTION=direction,
                     SNIPER_COMM=str(rec.get("comm", "")), SNIPER_ALERT="1" if is_alert(rec) else "0",
                     SNIPER_JSON=json.dumps(rec, ensure_ascii=False, separators=(",", ":"), default=str))
    return sink

def stats_count(direction, rec):
    STATS["events"][(rec.get("event", "open"), direction)] += 1
    if is_alert(rec):
        STATS["alerts"][rec.get("event", "open")] += 1

def _lbl(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

def render_metrics():
    L = ["# TYPE sniper_up gauge", "sniper_up 1",
         "# TYPE sniper_info gauge", f'sniper_info{{version="{_lbl(VERSION)}"}} 1',
         "# TYPE sniper_events_total counter"]
    for (evt, d), v in sorted(STATS["events"].items()):
        L.append(f'sniper_events_total{{event="{_lbl(evt)}",direction="{_lbl(d)}"}} {v}')
    L.append("# TYPE sniper_alerts_total counter")
    for evt, v in sorted(STATS["alerts"].items()):
        L.append(f'sniper_alerts_total{{event="{_lbl(evt)}"}} {v}')
    L.append("# TYPE sniper_lost_total counter")
    for k, v in sorted(LOST.items()):
        L.append(f'sniper_lost_total{{buffer="{_lbl(k)}"}} {v}')
    L.append("# TYPE sniper_shed_total counter")
    for k, v in sorted(SHED.items()):
        L.append(f'sniper_shed_total{{kind="{_lbl(k)}"}} {v}')
    L += ["# TYPE sniper_sink_errors_total counter", f"sniper_sink_errors_total {STATS['sink_errors']}",
          "# TYPE sniper_dns_pending gauge", f"sniper_dns_pending {len(DNS_PENDING)}",
          "# TYPE sniper_exec_cache_entries gauge", f"sniper_exec_cache_entries {len(EXEC_CACHE)}"]
    if BASELINE is not None:
        L += ["# TYPE sniper_baseline_entries gauge", f"sniper_baseline_entries {len(BASELINE.seen)}",
              "# TYPE sniper_baseline_learning gauge", f"sniper_baseline_learning {1 if BASELINE.learning() else 0}"]
    if WEBHOOK is not None:
        L += ["# TYPE sniper_webhook_sent_total counter", f"sniper_webhook_sent_total {WEBHOOK.sent}",
              "# TYPE sniper_webhook_failed_total counter", f"sniper_webhook_failed_total {WEBHOOK.failed}",
              "# TYPE sniper_webhook_dropped_total counter", f"sniper_webhook_dropped_total {WEBHOOK.dropped}",
              "# TYPE sniper_webhook_suppressed_total counter", f"sniper_webhook_suppressed_total {WEBHOOK.suppressed}"]
    return "\n".join(L) + "\n"

def start_metrics_server(addr):
    host, _, port = addr.rpartition(":")
    host = host or "127.0.0.1"

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.split("?")[0] != "/metrics":
                self.send_response(404)
                self.end_headers()
                return
            body = render_metrics().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer((host, int(port)), H)
    threading.Thread(target=srv.serve_forever, daemon=True, name="sniper-metrics").start()
    return srv

# ------------------------------------------------------------- global analitik durum
BASELINE = None
BEACON = None
IOCS = None
GEO = None
DNS_ANOMALY = None
ICMP_TRACK = None
WEBHOOK = None
METRICS_SRV = None
RELOAD = False

def load_ioc_file(path):
    try:
        obj = IOCSet.load(path)
        return obj
    except OSError as e:
        warn(f"IOC dosyasi okunamadi: {e}")
        return None

_HK_AT = 0.0
_BASE_SAVE_AT = 0.0

def housekeeping(force=False):
    global _HK_AT, _BASE_SAVE_AT
    now = time.monotonic()
    if not force and now - _HK_AT < 5.0:
        return
    _HK_AT = now
    exec_prune(now)
    if DNS_ANOMALY is not None:
        DNS_ANOMALY.gc(now)
    if BEACON is not None:
        BEACON.gc(now)
    if BASELINE is not None and (force or now - _BASE_SAVE_AT >= 60.0):
        _BASE_SAVE_AT = now
        BASELINE.save()

def reload_config():
    global RULES, RULES_DEFAULT, IOCS
    try:
        RULES, RULES_DEFAULT = load_rules(ARGS.config)
    except (OSError, ValueError) as e:
        warn(f"kural dosyasi yeniden yuklenemedi, eskisi korunuyor: {e}")
    if ARGS.ioc_file:
        new = load_ioc_file(ARGS.ioc_file)
        if new is not None:
            IOCS = new
    if BASELINE is not None:
        BASELINE.save()
    print(f"sniper: yapilandirma yeniden yuklendi (kurallar={len(RULES)}, "
          f"ioc={IOCS.count if IOCS else 0})", flush=True)

# ------------------------------------------------------------- karar: kaydet / atla / bastir
def should_skip(direction, rec):
    if IGNORE_ROOT and rec.get("uid") == 0:
        return True
    if rec.get("event") == "dns":
        return False
    if rec.get("event") == "drop":
        if IGNORE_PRIVATE_IN and is_private(rec.get("remote_ip", "")):
            return True
        return False
        
    if (IGNORE_LOOPBACK and is_loopback(rec.get("remote_ip", ""))
            and (is_loopback(rec.get("local_ip", "")) or is_unspecified(rec.get("local_ip", "")))):
        return True
    if direction == "outbound" and IGNORE_PRIVATE_OUT and is_private(rec.get("remote_ip", "")):
        return True
    if direction == "inbound" and IGNORE_PRIVATE_IN and is_private(rec.get("remote_ip", "")):
        return True
    return False

def service_port(direction, rec):
    return rec.get("remote_port") if direction == "outbound" else rec.get("local_port")

DEDUPE = {}
DEDUPE_MAX = 20000

def _emit_repeat(direction, ent):
    if ent["count"] <= 0:
        return
    r = dict(ent["rec"])
    r.update(event="repeat", ts=ent["last_ts"], count=ent["count"], window_s=ARGS.dedupe)
    emit(direction, r)

def dedupe_hit(direction, rec, now_s):
    win = ARGS.dedupe
    if win <= 0:
        return False
    key = (direction, rec.get("pid"), rec.get("comm"), rec.get("proto"), rec.get("remote_ip"),
           service_port(direction, rec), rec.get("dns_name", ""), rec.get("dns_type", ""),
           rec.get("event"), rec.get("tls_sni", ""))
    ent = DEDUPE.get(key)
    if ent is not None:
        if now_s - ent["first"] < win:
            ent["count"] += 1
            ent["last_ts"] = rec["ts"]
            return True
        _emit_repeat(direction, ent)
    if len(DEDUPE) >= DEDUPE_MAX:
        flush_dedupe(now_s)
    DEDUPE[key] = {"first": now_s, "count": 0, "last_ts": rec["ts"], "rec": rec, "direction": direction}
    return False

def flush_dedupe(now_s=None, force=False):
    now_s = time.time() if now_s is None else now_s
    for key in list(DEDUPE):
        ent = DEDUPE[key]
        if force or now_s - ent["first"] >= ARGS.dedupe:
            _emit_repeat(ent["direction"], ent)
            del DEDUPE[key]

def decide(direction, rec, now_s, use_dedupe):
    hit = ioc_check(rec)
    if hit:                      # IOC: kurallari, atlamalari ve dedupe'u gecersiz kilar
        rec["ioc"] = hit
        rec["alert"] = True
        geo_enrich(rec)
        return "log"
    if should_skip(direction, rec):
        return "drop"
    act = rules_action(direction, rec)
    if act == "ignore":
        return "drop"
    if act == "alert":
        rec["alert"] = True
    if use_dedupe and dedupe_hit(direction, rec, now_s):
        return "suppress"
    geo_enrich(rec)
    return "log"

TRACK = OrderedDict()
TRACK_MAX = 100000

def track_put(sk, decision, host, src, info, extra=None):
    if not sk:
        return
    TRACK[sk] = (decision, host, src, info, extra or {})
    TRACK.move_to_end(sk)
    while len(TRACK) > TRACK_MAX:
        TRACK.popitem(last=False)

# ------------------------------------------------------------- canli cikti
LIVE = not ARGS.quiet
COLOR = sys.stdout.isatty() and not ARGS.no_color
C_OUT, C_IN, C_DIM, C_RESET, C_RED, C_DNS = (
    ("\033[36m", "\033[33m", "\033[2m", "\033[0m", "\033[31m", "\033[35m") if COLOR
    else ("", "", "", "", "", ""))

BANNER = r"""
▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄              ▄▄▄▄█▄▄▄▄
▄▀░▒▒▓▓█▓▒█▄▀▄░▒▒▒▄ ▀▄░▒░▀▌▀▄░▒▒▒▓█▀▐░▒▒▒▓▓▓█░▄▀▄░▒▒▒▓▓▓█▓▌░▒▒▒▓▓▓█░▄        ▄▀▒░░ █ ░░▒▀▄
▌░░░▀▀▀▀▀█▀   ▐░▒▓▒█  ▌░▓█▌  ▐░▒░█   ▐░▒░▀▀▀▐▓░▌ ▐░▒░▀▀▀▒█▐▐░▒░▀▀▀▐▓░▌      █▒░    █    ░▒█
▐   ▀▀▀▀▄     ▐▓░▒▓▒▌ ▐▓░█▌  ▐▓ ▓▌   ▐▓ ▐▌ ▄▀▄▀  ▐▓ ▐▄▄▄   ▐▓ ▐▌ ▄▀▄▀      ▐░      █      ░▌
▀▄▄▄█▓▓▒▀▄   ▌▒▓█▌█░▄▐▒▓▓█  ▌▒▓▓▌   ▌▒▓▓▀▀▄▀    ▌▒▓▓▒░▌   ▌▒▓▓▀▀░▀▄       ██▀▀▀▀▀▀ + ▀▀▀▀▀▀██
▄▄▄▄ ▀▌▒░░▐▌  ▌░ █ ▐░▒░ ░░▌  ▌░ ▐▌   ▌░ ▐▀▀      ▌░ ▐▀▀    ▌░ ▐▀▀▄▓▒█      ▐░      █      ░▌
▐  ▀▄▄▀ ░ █▌ ▐▌  ▐▌ ▀▄ ░ ▐▌  ▌   █   ▐  █        ▌  ▀▄▄▄▀█ ▌  █   █░ █      █▒░    █    ░▒█
▐▌      ▄▄▀  █    ▀▄ ▀▄  █ ▄▀  ░▓█▄ ▄█  ▀▄     ▄▀        ▐▄▀  ▀▄ ▄▀   █      ▀▄▒░░ █ ░░▒▄▀
▀▀▀▀▀▀▀      ▀▀▀▀▀    ▀▀   ▀▀▀▀▀▀  ▀▀▀▀▀▀▀    ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀  ▀▀▀▀▀▀         ▀▀▀▀█▀▀▀▀
github.com/faruk-guler www.farukguler.com
"""

def print_banner():
    if ARGS.no_banner:
        return
    lines = BANNER.strip("\n").splitlines()
    half = (len(lines) + 1) // 2
    yellow, red, reset = ("\033[93m", "\033[91m", "\033[0m") if COLOR else ("", "", "")
    for i, ln in enumerate(lines):
        print(f"{yellow if i < half else red}{ln.rstrip()}{reset}")
    print(f'{C_DIM}  v{VERSION} | monitor-only | TCP+UDP+DNS+TLS+ICMP+Listen | format={ARGS.format} | Ctrl+C ile durdur{C_RESET}\n',
          flush=True)

def live_print(direction, rec):
    if not LIVE:
        return
    evt = rec.get("event", "open")
    if evt == "snapshot":
        return
    t = datetime.now().strftime("%H:%M:%S")
    who = _who(rec)
    out_dir = direction == "outbound"
    color = C_OUT if out_dir else C_IN
    alert = f'{C_RED}!{C_RESET} ' if is_alert(rec) else ""
    path = "" if evt in NOPATH_EVENTS else _path_str(direction, rec)
    host = f' ({rec["host_guess"]}, {rec["host_guess_source"]})' if rec.get("host_guess") else ""
    svc = f' svc={rec["service_guess"]}' if rec.get("service_guess") else ""
    cnt = f' x{rec.get("count")}' if (rec.get("count") or 1) > 1 else ""

    if evt == "dns":
        ans = ",".join(rec.get("dns_answers") or [])
        bad = rec.get("dns_rcode") != "NOERROR"
        line = (f'{C_DIM}{t}{C_RESET} {alert}{C_DNS}{"DNS" if out_dir else "DNS<"}{C_RESET} {who}  '
                f'{rec.get("dns_type")} {rec.get("dns_name")}')
        if ans:
            line += f' => {ans}'
        line += f'  {C_RED if bad else ""}{rec.get("dns_rcode")}{C_RESET}'
        if rec.get("dns_ms") is not None:
            line += f' {human_dur(rec["dns_ms"])}'
        line += f'  {C_DIM}via {rec["remote_ip"] if out_dir else rec["local_ip"]}{C_RESET}'
        if rec.get("dns_suspect"):
            line += f'  {C_RED}suspect={rec["dns_suspect"]}{C_RESET}'
    elif evt == "drop":
        owner = f'  listener={rec["comm"]}[{rec["pid"]}]' if rec.get("pid") else ""
        line = (f'{C_DIM}{t}{C_RESET} {color}IN-DROP{C_RESET} {path}  '
                f'{C_RED}reason={rec.get("reason")}{C_RESET}{cnt}{owner}')
    elif evt == "listen":
        lab = "LISTEN-UDP" if rec.get("proto") == "udp" else "LISTEN"
        why = f'  {C_RED}{rec["reason"]}{C_RESET}' if rec.get("reason") else ""
        line = (f'{C_DIM}{t}{C_RESET} {alert}{C_RED}{lab}{C_RESET} {who}  '
                f'listen={fmt_addr(rec["local_ip"], rec["local_port"], rec["family"])}{why}')
    elif evt == "udp":
        dlabel = "OUT-UDP" if out_dir else "IN-UDP"
        line = f'{C_DIM}{t}{C_RESET} {alert}{color}{dlabel}{C_RESET} {who}  {path}{host}{svc}{cnt}'
    elif evt == "open":
        dlabel = "OUT" if out_dir else "IN "
        line = f'{C_DIM}{t}{C_RESET} {alert}{color}{dlabel}{C_RESET} {who}  {path}{host}{svc}'
    elif evt == "close":
        bad = rec.get("outcome") == "failed" or rec.get("reason") in ("reset", "timeout", "refused")
        out_col = C_RED if bad else ""
        extra = ""
        if rec.get("reason"):
            extra += f' {out_col}reason={rec["reason"]}{C_RESET}'
        if rec.get("retrans"):
            extra += f' retrans={rec["retrans"]}'
        if rec.get("srtt_ms") is not None:
            extra += f' rtt={rec["srtt_ms"]}ms'
        dlabel = "OUT" if out_dir else "IN "
        line = (f'{C_DIM}{t} {dlabel.strip()}-CLOSE{C_RESET} {who}  {path}{host}{svc}  '
                f'dur={human_dur(rec.get("duration_ms"))} tx={human_bytes(rec.get("bytes_tx"))} '
                f'rx={human_bytes(rec.get("bytes_rx"))} {out_col}outcome={rec.get("outcome")}{C_RESET}{extra}')
    elif evt == "tls":
        bits = [f'sni={rec["tls_sni"]}'] if rec.get("tls_sni") else []
        bits += [f'ja4={rec["tls_ja4"]}'] if rec.get("tls_ja4") else []
        line = f'{C_DIM}{t}{C_RESET} {alert}{color}TLS{C_RESET} {who}  {path}  {" ".join(bits)}'
    elif evt == "icmp":
        sus = f'  {C_RED}suspect={rec["icmp_suspect"]}{C_RESET}' if rec.get("icmp_suspect") else ""
        line = (f'{C_DIM}{t}{C_RESET} {alert}{color}ICMP{C_RESET} {path}  {rec.get("icmp_type")} '
                f'len={rec.get("icmp_len")}{cnt}{sus}')
    elif evt == "new_peer":
        line = f'{C_DIM}{t}{C_RESET} {C_RED}NEW-PEER{C_RESET} {who}  {path}{host}{svc}'
    elif evt == "beacon":
        line = (f'{C_DIM}{t}{C_RESET} {C_RED}BEACON{C_RESET} {who}  {path}{host}  '
                f'interval={rec.get("beacon_interval_s")}s jitter={rec.get("beacon_jitter")} n={rec.get("count")}')
    elif evt == "tcp_event":
        line = f'{C_DIM}{t}{C_RESET} {color}TCP-EV{C_RESET} {who}  {path}  {C_RED}{rec.get("reason")}{C_RESET}{cnt}'
    elif evt == "rawsock":
        line = (f'{C_DIM}{t}{C_RESET} {C_RED}RAWSOCK{C_RESET} {who}  '
                f'kind={rec.get("sock_kind")} proto={rec.get("sock_proto")}')
    elif evt == "exec":
        line = f'{C_DIM}{t}{C_RESET} {C_DIM}EXEC{C_RESET} {who}  {rec.get("exe", "")}'
    else:
        dlabel = "OUT" if out_dir else "IN "
        line = f'{C_DIM}{t} {dlabel.strip()}-REPEAT{C_RESET} {who}  {path}  repeated={rec.get("count")}'
    if rec.get("ioc"):
        line += f'  {C_RED}IOC {rec["ioc"]}{C_RESET}'
    if ARGS.show_cmd and not ARGS.no_cmd and rec.get("cmdline"):
        line += f'  {C_DIM}| {rec["cmdline"][:120]}{C_RESET}'
    print(line, flush=True)

def emit(direction, rec):
    store(direction, rec)
    for sink in SINKS:
        try:
            sink(direction, rec)
        except Exception:
            STATS["sink_errors"] += 1
    stats_count(direction, rec)
    live_print(direction, rec)

# ------------------------------------------------------------- olay hatti (heapq + LAG)
LAG_S = 0.3
POLL_MS = 100
PENDING = []
_SEQ = 0

def event_wall(ts_us):
    return time.time() - (time.monotonic() - ts_us / 1e6)

def enqueue_wall(kind, wall, payload):
    global _SEQ
    _SEQ += 1
    heapq.heappush(PENDING, (wall, _SEQ, kind, payload))

def enqueue(kind, ts_us, payload):
    enqueue_wall(kind, event_wall(ts_us), payload)

def build_rec(event, wall, direction, family, lip, lport, rip, rport, pid, uid, comm, info, proto="tcp", ifname=None):
    rec = {
        "ts": datetime.fromtimestamp(wall, timezone.utc).isoformat(),
        "hostname": HOSTNAME,
        "event": event,
        "proto": proto,
        "uid": uid,
        "user": get_username(uid),
        "pid": pid,
        "ppid": info.get("ppid"),
        "comm": comm,
        "exe": info.get("exe", ""),
        "unit": info.get("unit", ""),
        "container": info.get("container", ""),
        "cmdline": info.get("cmdline", ""),
        "family": family,
        "local_ip": lip,
        "local_port": lport,
        "remote_ip": rip,
        "remote_port": rport,
    }
    svc = service_guess(proto, rport if direction == "outbound" else lport)
    if svc:
        rec["service_guess"] = svc
    ifn = ifname or IF_BY_IP.get(lip, "")
    if ifn:
        rec["ifname"] = ifn
    return rec

def _comm_str(raw):
    if isinstance(raw, str):
        return sanitize(raw)
    return sanitize(bytes(raw).split(b"\x00", 1)[0].decode(errors="replace"))

def _addr_pair(family, a, b):
    if family == 2:
        return (socket.inet_ntop(socket.AF_INET, a[:4]), socket.inet_ntop(socket.AF_INET, b[:4]), "ipv4")
    return ip6_to_str(a), ip6_to_str(b), "ipv6"

# ------------------------------------------------------------- DNS / FLOWS
FLOW_TTL = 120.0
FLOWS = OrderedDict()
FLOWS_MAX = 20000

def remember_flow(sport, raddr, wall, pid, uid, comm):
    key = (sport, raddr)
    FLOWS[key] = (wall, pid, uid, comm)
    FLOWS.move_to_end(key)
    while len(FLOWS) > FLOWS_MAX:
        FLOWS.popitem(last=False)

DNS_QTYPES = {1: "A", 2: "NS", 5: "CNAME", 10: "NULL", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
              33: "SRV", 35: "NAPTR", 43: "DS", 46: "RRSIG", 48: "DNSKEY", 50: "NSEC3", 52: "TLSA",
              64: "SVCB", 65: "HTTPS", 99: "SPF", 255: "ANY", 257: "CAA"}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

def _dns_label(raw):
    out = []
    for c in raw:
        if c in (0x2E, 0x5C):
            out.append("\\" + chr(c))
        elif 0x21 <= c <= 0x7E:
            out.append(chr(c))
        else:
            out.append("\\%03d" % c)
    return "".join(out)

def _dns_name(buf, off):
    labels, end, hops, total, n = [], None, 0, 0, len(buf)
    while True:
        if off >= n:
            raise ValueError("kisa paket")
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= n:
                raise ValueError("kisa isaretci")
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            if end is None:
                end = off + 2
            hops += 1
            if hops > 16 or ptr >= n:
                raise ValueError("isaretci dongusu")
            off = ptr
            continue
        if ln & 0xC0:
            raise ValueError("gecersiz etiket")
        off += 1
        if off + ln > n:
            raise ValueError("kisa etiket")
        total += ln + 1
        if total > 255:
            raise ValueError("ad cok uzun")
        labels.append(_dns_label(buf[off:off + ln]))
        off += ln
    if end is None:
        end = off
    return (".".join(labels).lower() or "."), end

def parse_dns(buf):
    if len(buf) < 12:
        return None
    tid, flags, qd, an = struct.unpack("!HHHH", buf[:8])
    if (flags >> 11) & 0xF != 0 or qd < 1 or qd > 8:
        return None
    qr = (flags >> 15) & 1
    try:
        qname, off = _dns_name(buf, 12)
        if off + 4 > len(buf):
            return None
        qtype = struct.unpack("!H", buf[off:off + 2])[0]
        off += 4
        for _ in range(qd - 1):
            _n, off = _dns_name(buf, off)
            off += 4
    except ValueError:
        return None
    answers = []
    if qr:
        try:
            for _ in range(min(an, 64)):
                _n, off = _dns_name(buf, off)
                if off + 10 > len(buf):
                    break
                rtype, _rc, _ttl, rdlen = struct.unpack("!HHIH", buf[off:off + 10])
                off += 10
                if off + rdlen > len(buf):
                    break
                if rtype == 1 and rdlen == 4:
                    answers.append(("A", socket.inet_ntop(socket.AF_INET, buf[off:off + 4])))
                elif rtype == 28 and rdlen == 16:
                    answers.append(("AAAA", socket.inet_ntop(socket.AF_INET6, buf[off:off + 16])))
                elif rtype == 5:
                    try:
                        answers.append(("CNAME", _dns_name(buf, off)[0]))
                    except ValueError:
                        pass
                off += rdlen
        except ValueError:
            pass
    return {"id": tid, "qr": qr, "rcode": flags & 0xF, "tc": bool((flags >> 9) & 1),
            "qname": qname, "qtype": qtype, "answers": answers}

LOCAL_ADDRS = set()
_LOCAL_AT = 0.0

def refresh_local_addrs(force=False):
    global _LOCAL_AT, LOCAL_ADDRS
    now = time.monotonic()
    if not force and now - _LOCAL_AT < 30.0:
        return
    _LOCAL_AT = now
    s = set()
    try:
        last = None
        with open("/proc/net/fib_trie", "r", encoding="ascii", errors="replace") as f:
            for ln in f:
                t = ln.strip()
                if t.startswith("|--"):
                    last = t[3:].strip()
                elif t.startswith("/32 host LOCAL") and last:
                    try:
                        s.add(socket.inet_aton(last))
                    except OSError:
                        pass
    except OSError:
        pass
    try:
        with open("/proc/net/if_inet6", "r", encoding="ascii", errors="replace") as f:
            for ln in f:
                parts = ln.split()
                if parts and len(parts[0]) == 32:
                    try:
                        s.add(bytes.fromhex(parts[0]))
                    except ValueError:
                        pass
    except OSError:
        pass
    LOCAL_ADDRS = s
    refresh_if_map()

def is_local(raw):
    if raw in LOCAL_ADDRS:
        return True
    if len(raw) == 4:
        return raw[0] == 127
    return raw == b"\x00" * 15 + b"\x01"

def ip_text(raw):
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)

def _norm_addr(raw):
    if len(raw) == 16 and raw[:12] == b"\x00" * 10 + b"\xff\xff":
        return raw[12:]
    return raw

def parse_ip_udp(pkt):
    n = len(pkt)
    if n < 20:
        return None
    ver = pkt[0] >> 4
    if ver == 4:
        ihl = (pkt[0] & 0x0F) * 4
        if ihl < 20 or n < ihl + 8 or pkt[9] != 17:
            return None
        if struct.unpack("!H", pkt[6:8])[0] & 0x1FFF:
            return None
        src, dst, off = pkt[12:16], pkt[16:20], ihl
    elif ver == 6:
        if n < 48 or pkt[6] != 17:
            return None
        src, dst, off = _norm_addr(pkt[8:24]), _norm_addr(pkt[24:40]), 40
    else:
        return None
    sport, dport, ulen = struct.unpack("!HHH", pkt[off:off + 6])
    if ulen < 8:
        return None
    return {"src": src, "dst": dst, "sport": sport, "dport": dport, "payload": pkt[off + 8:off + ulen]}

SO_ATTACH_FILTER = 26
SO_RCVBUFFORCE = 33
SO_TIMESTAMPNS_OPT = getattr(socket, "SO_TIMESTAMPNS", 35)
PKT_SOCK = None
_PKT_ERR_WARNED = set()

class SockFilter(ct.Structure):
    _fields_ = [("code", ct.c_ushort), ("jt", ct.c_ubyte), ("jf", ct.c_ubyte), ("k", ct.c_uint)]

class SockFprog(ct.Structure):
    _fields_ = [("len", ct.c_ushort), ("filter", ct.POINTER(SockFilter))]

_LDB_ABS, _LDH_ABS, _LDH_IND, _LDXB_MSH = 0x30, 0x28, 0x48, 0xB1
_AND_K, _JEQ_K, _JSET_K, _RET_K = 0x54, 0x15, 0x45, 0x06

def dns_bpf_program():
    prog = [
        (_LDB_ABS, 0, 0, 0),
        (_AND_K, 0, 0, 0xF0),
        (_JEQ_K, "v4", "chk6", 0x40),
        "v4",
        (_LDB_ABS, 0, 0, 9),
        (_JEQ_K, "v4a", "rej", 17),
        "v4a",
        (_LDH_ABS, 0, 0, 6),
        (_JSET_K, "rej", "v4b", 0x1FFF),
        "v4b",
        (_LDXB_MSH, 0, 0, 0),
        (_LDH_IND, 0, 0, 0),
        (_JEQ_K, "acc", "v4c", 53),
        "v4c",
        (_LDH_IND, 0, 0, 2),
        (_JEQ_K, "acc", "rej", 53),
        "chk6",
        (_JEQ_K, "v6", "rej", 0x60),
        "v6",
        (_LDB_ABS, 0, 0, 6),
        (_JEQ_K, "v6a", "rej", 17),
        "v6a",
        (_LDH_ABS, 0, 0, 40),
        (_JEQ_K, "acc", "v6b", 53),
        "v6b",
        (_LDH_ABS, 0, 0, 42),
        (_JEQ_K, "acc", "rej", 53),
        "acc",
        (_RET_K, 0, 0, 0x40000),
        "rej",
        (_RET_K, 0, 0, 0),
    ]
    labels, insns = {}, []
    for item in prog:
        if isinstance(item, str):
            labels[item] = len(insns)
        else:
            insns.append(item)
    out = []
    for i, (op, jt, jf, k) in enumerate(insns):
        jt = labels[jt] - i - 1 if isinstance(jt, str) else jt
        jf = labels[jf] - i - 1 if isinstance(jf, str) else jf
        out.append((op, jt, jf, k))
    return out

def open_dns_socket():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003))
    try:
        insns = dns_bpf_program()
        arr = (SockFilter * len(insns))(*[SockFilter(*i) for i in insns])
        s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, bytes(SockFprog(len(insns), arr)))
        for opt in (SO_RCVBUFFORCE, socket.SO_RCVBUF):
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, 4 * 1024 * 1024)
                break
            except OSError:
                continue
        try:
            s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS_OPT, 1)
        except OSError:
            pass
        s.setblocking(False)
    except Exception:
        s.close()
        raise
    return s

def drain_packets(limit=4000):
    for kind, sock in PKT_SOCKS:
        for _ in range(limit):
            try:
                data, anc, _flags, addr = sock.recvmsg(8192, socket.CMSG_SPACE(16))
            except (BlockingIOError, InterruptedError):
                break
            except OSError as e:
                if kind not in _PKT_ERR_WARNED:
                    _PKT_ERR_WARNED.add(kind)
                    warn(f"{kind} paket soketi okuma hatasi: {e}")
                break
            pkttype = addr[2] if isinstance(addr, tuple) and len(addr) > 2 else 0
            if pkttype not in (0, 4):
                continue
            wall = None
            for level, ctype, cdata in anc:
                if level == socket.SOL_SOCKET and ctype == SO_TIMESTAMPNS_OPT:
                    if len(cdata) >= 16:
                        sec, nsec = struct.unpack("@qq", cdata[:16])
                    elif len(cdata) >= 8:
                        sec, nsec = struct.unpack("@ii", cdata[:8])
                    else:
                        continue
                    wall = sec + nsec / 1e9
            if wall is None:
                wall = time.time()
            ifname = addr[0] if isinstance(addr, tuple) and addr else ""
            if kind == "dns":
                parsed = parse_ip_udp(data)
                if parsed is not None and (parsed["sport"] == 53 or parsed["dport"] == 53):
                    parsed["ifname"] = ifname
                    enqueue_wall("pkt", wall, parsed)
            elif kind == "tls":
                parsed = parse_ip_tcp(data)
                if parsed is not None:
                    parsed["ifname"] = ifname
                    enqueue_wall("tlspkt", wall, parsed)
            elif kind == "icmp":
                parsed = parse_icmp(data)
                if parsed is not None:
                    parsed["ifname"] = ifname
                    enqueue_wall("icmppkt", wall, parsed)

DNS_TIMEOUT = 5.0
DNS_PENDING = OrderedDict()
DNS_PENDING_MAX = 20000
DNS_SEEN = OrderedDict()

def _new_txn(wall, client, cport, server, msg, ifname=""):
    local_c, local_s = is_local(client), is_local(server)
    if not (local_c or local_s):
        return None
    direction = "outbound" if local_c else "inbound"
    flow = None
    if direction == "outbound":
        flow = FLOWS.get((cport, server))
        if flow is not None and abs(wall - flow[0]) > FLOW_TTL:
            flow = None
    return {"wall": wall, "client": client, "cport": cport, "server": server, "direction": direction,
            "flow": flow, "qname": msg["qname"], "qtype": msg["qtype"], "ifname": ifname}

def emit_dns(txn, rcode_str, answers, tc, ms):
    flow = txn["flow"]
    pid, uid, comm = (flow[1], flow[2], flow[3]) if flow else (None, None, "-")
    direction = txn["direction"]
    family = "ipv4" if len(txn["server"]) == 4 else "ipv6"
    cip, sip = ip_text(txn["client"]), ip_text(txn["server"])
    if direction == "outbound":
        lip, lport, rip, rport = cip, txn["cport"], sip, 53
    else:
        lip, lport, rip, rport = sip, 53, cip, txn["cport"]
    info = get_proc_info(pid) if pid else {}
    rec = build_rec("dns", txn["wall"], direction, family, lip, lport, rip, rport,
                    pid, uid, comm, info, proto="udp", ifname=txn.get("ifname"))
    rec["dns_name"] = txn["qname"]
    rec["dns_type"] = DNS_QTYPES.get(txn["qtype"], f"TYPE{txn['qtype']}")
    rec["dns_rcode"] = rcode_str
    rec["dns_answers"] = [(v if t in ("A", "AAAA") else f"CNAME:{v}") for t, v in answers[:16]]
    rec["dns_ms"] = None if ms is None else round(ms, 3)
    rec["dns_tc"] = bool(tc)
    if DNS_ANOMALY is not None:
        flags = DNS_ANOMALY.check(txn["qname"], rec["dns_type"], rcode_str, pid or cip, txn["wall"])
        if flags:
            rec["dns_suspect"] = "|".join(flags)
            if dns_is_alert(flags):
                rec["alert"] = True
    for t, v in answers:
        if t in ("A", "AAAA"):
            remember_dns_answer(pid if direction == "outbound" else 0, v, txn["qname"], txn["wall"])
    if decide(direction, rec, txn["wall"], True) == "log":
        emit(direction, rec)

def dns_expire(cutoff):
    while DNS_PENDING:
        _key, txn = next(iter(DNS_PENDING.items()))
        if txn["wall"] + DNS_TIMEOUT > cutoff:
            break
        DNS_PENDING.popitem(last=False)
        emit_dns(txn, "timeout", [], False, None)

def do_pkt(wall, p):
    msg = parse_dns(p["payload"])
    if msg is None:
        return
    src, dst, sport, dport = p["src"], p["dst"], p["sport"], p["dport"]
    if msg["qr"]:
        if sport != 53:
            return
        client, cport, server = dst, dport, src
    else:
        if dport != 53:
            return
        client, cport, server = src, sport, dst
    
    dkey = (src, sport, dst, dport, msg["id"], msg["qr"], hash(p["payload"]))
    seen = DNS_SEEN.get(dkey)
    if seen is not None and abs(wall - seen) < 1.5:
        return
    DNS_SEEN[dkey] = wall
    DNS_SEEN.move_to_end(dkey)
    while DNS_SEEN and (len(DNS_SEEN) > 20000 or wall - next(iter(DNS_SEEN.values())) > 5.0):
        DNS_SEEN.popitem(last=False)
        
    txkey = (client, cport, server, msg["id"])
    if not msg["qr"]:
        txn = _new_txn(wall, client, cport, server, msg, p.get("ifname", ""))
        if txn is None:
            return
        DNS_PENDING[txkey] = txn
        DNS_PENDING.move_to_end(txkey)
        while len(DNS_PENDING) > DNS_PENDING_MAX:
            DNS_PENDING.popitem(last=False)
        return
    
    txn = DNS_PENDING.get(txkey)
    ms = None
    if txn is not None and txn["qname"] == msg["qname"] and txn["qtype"] == msg["qtype"]:
        DNS_PENDING.pop(txkey, None)
        ms = max(0.0, (wall - txn["wall"]) * 1000.0)
    else:
        txn = _new_txn(wall, client, cport, server, msg, p.get("ifname", ""))
        if txn is None:
            return
    emit_dns(txn, DNS_RCODES.get(msg["rcode"], f"RCODE{msg['rcode']}"), msg["answers"], msg["tc"], ms)

# ------------------------------------------------------------- drop listener
_DROP_KINDS = {2: "no_listener", 3: "accept_queue_full", 4: "handshake_failed",
               5: "synack_retransmit", 6: "reset_sent"}
_LISTENER_KINDS = {3, 4, 5}
_LISTEN_CACHE = {}
LISTEN_TTL = 60.0

def listener_info(port):
    now = time.monotonic()
    ent = _LISTEN_CACHE.get(port)
    if ent is not None and now - ent[0] < LISTEN_TTL:
        return ent[1]
    res = None
    try:
        rows = parse_proc_net_tcp("/proc/net/tcp", False) + parse_proc_net_tcp("/proc/net/tcp6", True)
        inodes = {r["inode"]: r for r in rows if r["state"] == "0A" and r["lport"] == port}
        for ino, pid in build_inode_pid_map(set(inodes)).items():
            res = {"pid": pid, "uid": inodes[ino]["uid"]}
            break
    except Exception:
        res = None
    if len(_LISTEN_CACHE) > 1024:
        _LISTEN_CACHE.clear()
    _LISTEN_CACHE[port] = (now, res)
    return res

def proc_comm(pid):
    try:
        with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as f:
            return sanitize(f.read().strip())
    except OSError:
        return ""

# ------------------------------------------------------------- olay isleyicileri
def _extra_from(rec):
    return {k: rec[k] for k in ("ioc", "alert", "geo_cc", "asn", "asn_org", "netns") if k in rec}

def ip_raw(ip):
    try:
        return socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)
    except (OSError, ValueError, TypeError):
        return b""

FLOWS_TCP = OrderedDict()
FLOWS_TCP_MAX = 30000

def remember_tcp_flow(sport, rip, wall, pid, uid, comm, sk):
    key = (sport, ip_raw(rip))
    FLOWS_TCP[key] = (wall, pid, uid, comm, sk)
    FLOWS_TCP.move_to_end(key)
    while len(FLOWS_TCP) > FLOWS_TCP_MAX:
        FLOWS_TCP.popitem(last=False)

def analytics_outbound(rec, wall, beacon=True):
    """Baseline (new_peer) ve beaconing; sonuc kayitlari kurallardan gecirilerek yazilir."""
    host = rec.get("host_guess")
    port = rec.get("remote_port")
    if BASELINE is not None:
        res = BASELINE.observe(baseline_keys("out", rec.get("comm"), host, rec.get("remote_ip"), port,
                                             rec.get("proto")), wall)
        if res == "new":
            r = dict(rec)
            r.update(event="new_peer", reason="first_seen", alert=True)
            r.pop("count", None)
            if decide("outbound", r, wall, False) == "log":
                emit("outbound", r)
    if beacon and BEACON is not None:
        res = BEACON.observe((rec.get("comm"), host or rec.get("remote_ip"), port, rec.get("proto")), wall)
        if res:
            r = dict(rec)
            r.update(event="beacon", alert=True, beacon_interval_s=res["interval_s"],
                     beacon_jitter=res["jitter"], count=res["count"])
            if decide("outbound", r, wall, False) == "log":
                emit("outbound", r)

def do_host(wall, p):
    remember_host(p["pid"], p["host"], p["source"], wall)

def do_open(wall, p):
    direction, family = p["direction"], p["family"]
    if family == "ipv4":
        lip, rip = ip4_to_str(p["saddr"]), ip4_to_str(p["daddr"])
    else:
        lip, rip = ip6_to_str(p["saddr"]), ip6_to_str(p["daddr"])
    pid = p["pid"]
    info = get_proc_info(pid)
    rec = build_rec("open", wall, direction, family, lip, p["sport"], rip, p["dport"],
                    pid, p["uid"], _comm_str(p["comm"]), info)
    if p.get("netns"):
        rec["netns"] = p["netns"]
    host = src = None
    if direction == "outbound":
        host, src = resolve_host(pid, rip, wall)
        if host:
            rec["host_guess"] = host
            rec["host_guess_source"] = src
        remember_tcp_flow(p["sport"], rip, wall, pid, p["uid"], rec["comm"], p["sk"])
    decision = decide(direction, rec, wall, True)
    if LIFECYCLE_ON:
        track_put(p["sk"], decision, host, src, info, _extra_from(rec))
    if decision == "log":
        emit(direction, rec)
    if direction == "outbound" and decision != "drop":
        analytics_outbound(rec, wall)

def do_close(wall, p):
    direction = "outbound" if p["dir"] == 1 else "inbound"
    if p["family"] == 2:
        family = "ipv4"
        lip = socket.inet_ntop(socket.AF_INET, p["saddr"][:4])
        rip = socket.inet_ntop(socket.AF_INET, p["daddr"][:4])
    else:
        family = "ipv6"
        lip, rip = ip6_to_str(p["saddr"]), ip6_to_str(p["daddr"])
    ent = TRACK.pop(p["sk"], None)
    info = ent[3] if ent is not None else {}
    rec = build_rec("close", wall, direction, family, lip, p["sport"], rip, p["dport"],
                    p["pid"], p["uid"], _comm_str(p["comm"]), info)
    if ent is not None:
        decision, host, src = ent[0], ent[1], ent[2]
        if host:
            rec["host_guess"] = host
            rec["host_guess_source"] = src
        rec.update(ent[4] if len(ent) > 4 and ent[4] else {})
    else:
        decision = decide(direction, rec, wall, False)
    if decision != "log":
        return
    if p.get("netns") and "netns" not in rec:
        rec["netns"] = p["netns"]
    rec["duration_ms"] = round(p["dur_us"] / 1000.0, 3)
    rec["bytes_tx"] = p["tx"] if BYTES_ON else None
    rec["bytes_rx"] = p["rx"] if BYTES_ON else None
    rec["outcome"] = "ok" if p["established"] else "failed"
    reason = close_reason(p.get("err", 0), p["established"])
    if reason:
        rec["reason"] = reason
    rec["retrans"] = p.get("retrans", 0)
    if HEALTH_ON:
        if p.get("srtt_us"):
            rec["srtt_ms"] = round(p["srtt_us"] / 8000.0, 3)
        if p.get("snd_cwnd"):
            rec["snd_cwnd"] = p["snd_cwnd"]
        if p.get("mss"):
            rec["mss"] = p["mss"]
        if p.get("bytes_retrans"):
            rec["bytes_retrans"] = p["bytes_retrans"]
    emit(direction, rec)

def do_udp(wall, p):
    pid, uid = p["pid"], p["uid"]
    comm = _comm_str(p["comm"])
    if p["dport"] == 53:
        rraw = p["daddr"][:4] if p["family"] == 2 else p["daddr"][:16]
        remember_flow(p["sport"], rraw, wall, pid, uid, comm)
        if DNS_ON:
            return

    lip, rip, family = _addr_pair(p["family"], p["saddr"], p["daddr"])
    info = get_proc_info(pid)
    rec = build_rec("udp", wall, "outbound", family, lip, p["sport"], rip, p["dport"],
                    pid, uid, comm, info, proto="udp")
    rec["count"] = p.get("count", 1)
    if p.get("netns"):
        rec["netns"] = p["netns"]
    host, src = resolve_host(pid, rip, wall)
    if host:
        rec["host_guess"] = host
        rec["host_guess_source"] = src
    decision = decide("outbound", rec, wall, True)
    if decision == "log":
        emit("outbound", rec)
    if decision != "drop" and p["dport"] != 53:
        analytics_outbound(rec, wall, beacon=False)

def do_udp_in(wall, p):
    lip, rip, family = _addr_pair(p["family"], p["laddr"], p["raddr"])
    # Gelen UDP softirq baglaminda islenir: surec bilinmez (pid/uid None).
    rec = build_rec("udp", wall, "inbound", family, lip, p["lport"], rip, p["rport"],
                    None, None, "-", {}, proto="udp")
    rec["count"] = p.get("count", 1)
    if p.get("netns"):
        rec["netns"] = p["netns"]
    if decide("inbound", rec, wall, True) == "log":
        emit("inbound", rec)

def do_drop(wall, p):
    lip, rip, family = _addr_pair(p["family"], p["laddr"], p["raddr"])
    reason = _DROP_KINDS.get(p["kind"], f"kind{p['kind']}")
    pid = uid = None
    comm, info = "", {}
    if p["kind"] in _LISTENER_KINDS:
        li = listener_info(p["lport"])
        if li:
            pid, uid = li["pid"], li["uid"]
            info = get_proc_info(pid)
            comm = info.get("comm") or proc_comm(pid)
    rec = build_rec("drop", wall, "inbound", family, lip, p["lport"], rip, p["rport"],
                    pid, uid, comm, info, proto="tcp")
    rec["reason"] = reason
    rec["count"] = p.get("count", 1)
    if decide("inbound", rec, wall, False) == "log":
        emit("inbound", rec)

def do_listen(wall, p):
    v4 = p["family"] == 2
    family = "ipv4" if v4 else "ipv6"
    lip = socket.inet_ntop(socket.AF_INET, p["saddr"][:4]) if v4 else ip6_to_str(p["saddr"])
    proto = "udp" if p.get("proto") == 17 else "tcp"
    pid = p["pid"]
    info = get_proc_info(pid)
    comm = _comm_str(p["comm"])
    rec = build_rec("listen", wall, "inbound", family, lip, p["sport"], "0.0.0.0" if v4 else "::", 0,
                    pid, p["uid"], comm, info, proto=proto)
    if p.get("netns"):
        rec["netns"] = p["netns"]
    if BASELINE is not None:
        if BASELINE.observe([f"listen\t{comm}\t{p['sport']}\t{proto}"], wall) == "new":
            rec["alert"] = True
            rec["reason"] = "new_listen"
    if decide("inbound", rec, wall, False) == "log":
        emit("inbound", rec)

def do_exec(wall, p):
    pid = p["pid"]
    comm = _comm_str(p["comm"])
    info = {"ppid": p["ppid"], "comm": comm, "exe": sanitize(p["fn"]), "unit": "", "container": "",
            "cmdline": p["cmdline"]}
    live = read_proc_info(pid) if pid else None
    if live:
        info["unit"], info["container"] = live.get("unit", ""), live.get("container", "")
    exec_remember(pid, info)
    if ARGS.log_exec:
        rec = build_rec("exec", wall, "outbound", "", "", 0, "", 0, pid, p["uid"], comm, info, proto="")
        if decide("outbound", rec, wall, False) == "log":
            emit("outbound", rec)

def do_tcpev(wall, p):
    direction = "outbound" if p["dir"] == 1 else "inbound"
    lip, rip, family = _addr_pair(p["family"], p["saddr"], p["daddr"])
    info = get_proc_info(p["pid"])
    rec = build_rec("tcp_event", wall, direction, family, lip, p["sport"], rip, p["dport"],
                    p["pid"], p["uid"], _comm_str(p["comm"]), info)
    rec["reason"] = {8: "retransmit", 9: "reset_received"}.get(p["kind"], f"kind{p['kind']}")
    rec["count"] = p.get("count", 1)
    if p.get("netns"):
        rec["netns"] = p["netns"]
    if direction == "outbound":
        host, src = resolve_host(p["pid"], rip, wall)
        if host:
            rec["host_guess"], rec["host_guess_source"] = host, src
    if decide(direction, rec, wall, True) == "log":
        emit(direction, rec)

_RAW_KINDS = {1: "inet_raw", 2: "icmp_dgram", 3: "af_packet"}

def do_rawsock(wall, p):
    if p["pid"] == os.getpid():
        return
    info = get_proc_info(p["pid"])
    rec = build_rec("rawsock", wall, "outbound", "", "", 0, "", 0, p["pid"], p["uid"],
                    _comm_str(p["comm"]), info, proto="")
    rec["sock_kind"] = _RAW_KINDS.get(p["kind"], f"kind{p['kind']}")
    rec["sock_proto"] = p["protocol"]
    if p.get("netns"):
        rec["netns"] = p["netns"]
    if decide("outbound", rec, wall, False) == "log":
        emit("outbound", rec)

_TLS_VERS = {0x0304: "1.3", 0x0303: "1.2", 0x0302: "1.1", 0x0301: "1.0", 0x0300: "SSL3"}
TLS_SEEN = OrderedDict()

def tls_version(h):
    sv = [v for v in h["sup_versions"] if not _is_grease(v)]
    return _TLS_VERS.get(max(sv) if sv else h["version"], "")

def do_tlspkt(wall, p):
    src_local = is_local(p["src"])
    if not src_local and not ARGS.tls_inbound:
        return
    h = parse_client_hello(p["payload"])
    if h is None:
        return
    key = (p["src"], p["sport"], p["dst"], p["dport"])
    prev = TLS_SEEN.get(key)
    if prev is not None and abs(wall - prev) < 3.0:
        return
    TLS_SEEN[key] = wall
    TLS_SEEN.move_to_end(key)
    while len(TLS_SEEN) > 20000:
        TLS_SEEN.popitem(last=False)
    family = "ipv4" if len(p["src"]) == 4 else "ipv6"
    sni = h["sni"]
    pid = uid = None
    comm, sk = "-", None
    if src_local:
        direction = "outbound"
        lip, lport, rip, rport = ip_text(p["src"]), p["sport"], ip_text(p["dst"]), p["dport"]
        flow = FLOWS_TCP.get((p["sport"], p["dst"]))
        if flow is not None and abs(wall - flow[0]) < 600.0:
            _w, pid, uid, comm, sk = flow
    else:
        direction = "inbound"
        lip, lport, rip, rport = ip_text(p["dst"]), p["dport"], ip_text(p["src"]), p["sport"]
    info = get_proc_info(pid) if pid else {}
    rec = build_rec("tls", wall, direction, family, lip, lport, rip, rport, pid, uid, comm, info,
                    ifname=p.get("ifname"))
    if sni:
        rec["tls_sni"] = sni
        if direction == "outbound":
            rec["host_guess"], rec["host_guess_source"] = sni, "sni-pkt"
            remember_sni(pid or 0, rip, sni, wall)
            ent = TRACK.get(sk) if sk else None
            if ent is not None:
                TRACK[sk] = (ent[0], sni, "sni-pkt") + tuple(ent[3:])
    if h["truncated"]:
        rec["tls_partial"] = True
    else:
        rec["tls_ja3"] = ja3(h)
        rec["tls_ja4"] = ja4(h)
    ver = tls_version(h)
    if ver:
        rec["tls_ver"] = ver
    if h["alpn"]:
        rec["tls_alpn"] = sanitize(h["alpn"][0])
    if decide(direction, rec, wall, True) == "log":
        emit(direction, rec)

def do_icmppkt(wall, p):
    typ = ICMP_TYPES.get(p["type"])
    if typ is None or ICMP_TRACK is None:
        return
    src_local, dst_local = is_local(p["src"]), is_local(p["dst"])
    if not (src_local or dst_local):
        return
    direction = "outbound" if src_local else "inbound"
    do_emit, cnt, flags = ICMP_TRACK.observe((p["src"], p["dst"], p["type"]), p["plen"], wall)
    if not do_emit:
        return
    family = "ipv4" if len(p["src"]) == 4 else "ipv6"
    a, b2 = ip_text(p["src"]), ip_text(p["dst"])
    lip, rip = (a, b2) if src_local else (b2, a)
    rec = build_rec("icmp", wall, direction, family, lip, 0, rip, 0, None, None, "-", {},
                    proto="icmp", ifname=p.get("ifname"))
    rec["icmp_type"], rec["icmp_id"], rec["icmp_len"], rec["count"] = typ, p["id"], p["plen"], cnt
    if flags:
        rec["icmp_suspect"] = "|".join(flags)
        rec["alert"] = True
    if decide(direction, rec, wall, False) == "log":
        emit(direction, rec)

HANDLERS = {"host": do_host, "open": do_open, "close": do_close, "udp": do_udp, "udp_in": do_udp_in,
            "drop": do_drop, "pkt": do_pkt, "listen": do_listen, "exec": do_exec, "tcpev": do_tcpev,
            "rawsock": do_rawsock, "tlspkt": do_tlspkt, "icmppkt": do_icmppkt}

def process_pending(force=False):
    cutoff = time.time() - LAG_S
    while PENDING and (force or PENDING[0][0] <= cutoff):
        wall, _seq, kind, payload = heapq.heappop(PENDING)
        try:
            HANDLERS[kind](wall, payload)
        except Exception as e:
            print(f"isleme hatasi ({kind}): {e}", file=sys.stderr, flush=True)
    if not force:
        try:
            dns_expire(cutoff)
        except Exception as e:
            print(f"isleme hatasi (dns_expire): {e}", file=sys.stderr, flush=True)

# ------------------------------------------------------------- BPF geri cagirimlari
def make_open_cb(perf_name, direction, family):
    def cb(cpu, data, size):
        try:
            ev = b[perf_name].event(data)
            if family == "ipv4":
                sa, da = int(ev.saddr), int(ev.daddr)
            else:
                sa, da = bytes(ev.saddr), bytes(ev.daddr)
            enqueue("open", int(ev.ts_us), {
                "direction": direction, "family": family, "sk": int(ev.sk),
                "pid": int(ev.pid), "uid": int(ev.uid), "saddr": sa, "daddr": da,
                "sport": int(ev.sport), "dport": int(ev.dport), "comm": bytes(ev.comm),
                "netns": int(ev.netns),
            })
        except Exception as e:
            print(f"handler hatasi ({perf_name}): {e}", file=sys.stderr, flush=True)
    return cb

def close_cb(cpu, data, size):
    try:
        ev = b["close_events"].event(data)
        enqueue("close", int(ev.ts_us), {
            "sk": int(ev.sk), "dur_us": int(ev.dur_us), "tx": int(ev.tx_bytes), "rx": int(ev.rx_bytes),
            "pid": int(ev.pid), "uid": int(ev.uid),
            "saddr": bytes(ev.saddr), "daddr": bytes(ev.daddr),
            "sport": int(ev.sport), "dport": int(ev.dport), "family": int(ev.family),
            "dir": int(ev.dir), "established": int(ev.established), "comm": bytes(ev.comm),
            "err": int(ev.err), "retrans": int(ev.retrans), "netns": int(ev.netns),
            "srtt_us": int(ev.srtt_us), "snd_cwnd": int(ev.snd_cwnd), "mss": int(ev.mss),
            "bytes_retrans": int(ev.bytes_retrans),
        })
    except Exception as e:
        print(f"handler hatasi (close_events): {e}", file=sys.stderr, flush=True)

def udp_cb(cpu, data, size):
    try:
        ev = b["udp_events"].event(data)
        enqueue("udp", int(ev.ts_us), {
            "pid": int(ev.pid), "uid": int(ev.uid),
            "saddr": bytes(ev.saddr), "daddr": bytes(ev.daddr),
            "sport": int(ev.sport), "dport": int(ev.dport), "family": int(ev.family),
            "count": int(ev.count), "comm": bytes(ev.comm), "netns": int(ev.netns),
        })
    except Exception as e:
        print(f"handler hatasi (udp_events): {e}", file=sys.stderr, flush=True)

def udp_in_cb(cpu, data, size):
    try:
        ev = b["udp_in_events"].event(data)
        enqueue("udp_in", int(ev.ts_us), {
            "raddr": bytes(ev.raddr), "laddr": bytes(ev.laddr),
            "rport": int(ev.rport), "lport": int(ev.lport), "family": int(ev.family),
            "count": int(ev.count), "netns": int(ev.netns),
        })
    except Exception as e:
        print(f"handler hatasi (udp_in_events): {e}", file=sys.stderr, flush=True)

def drop_cb(cpu, data, size):
    try:
        ev = b["drop_events"].event(data)
        enqueue("drop", int(ev.ts_us), {
            "raddr": bytes(ev.raddr), "laddr": bytes(ev.laddr),
            "rport": int(ev.rport), "lport": int(ev.lport), "family": int(ev.family),
            "kind": int(ev.kind), "count": int(ev.count),
        })
    except Exception as e:
        print(f"handler hatasi (drop_events): {e}", file=sys.stderr, flush=True)

def host_cb(cpu, data, size):
    try:
        ev = b["host_events"].event(data)
        host = bytes(ev.host).split(b"\x00", 1)[0].decode(errors="replace")
        enqueue("host", int(ev.ts_us), {
            "pid": int(ev.pid), "source": "dns" if int(ev.source) == 1 else "sni", "host": host,
        })
    except Exception as e:
        print(f"handler hatasi (host_events): {e}", file=sys.stderr, flush=True)

def listen_cb(cpu, data, size):
    try:
        ev = b["listen_events"].event(data)
        enqueue("listen", int(ev.ts_us), {
            "pid": int(ev.pid), "uid": int(ev.uid),
            "saddr": bytes(ev.saddr), "sport": int(ev.sport), "family": int(ev.family),
            "comm": bytes(ev.comm), "netns": int(ev.netns), "proto": int(ev.proto),
        })
    except Exception as e:
        print(f"handler hatasi (listen_events): {e}", file=sys.stderr, flush=True)

def exec_cb(cpu, data, size):
    try:
        ev = b["exec_events"].event(data)
        argv = bytes(ev.argv)[:int(ev.argv_len)].replace(b"\x00", b" ").decode(errors="replace").strip()
        enqueue("exec", int(ev.ts_us), {
            "pid": int(ev.pid), "ppid": int(ev.ppid), "uid": int(ev.uid), "comm": bytes(ev.comm),
            "fn": bytes(ev.fn).split(b"\x00", 1)[0].decode(errors="replace"),
            "cmdline": sanitize(argv),
        })
    except Exception as e:
        print(f"handler hatasi (exec_events): {e}", file=sys.stderr, flush=True)

def tcpev_cb(cpu, data, size):
    try:
        ev = b["tcpev_events"].event(data)
        enqueue("tcpev", int(ev.ts_us), {
            "pid": int(ev.pid), "uid": int(ev.uid),
            "saddr": bytes(ev.saddr), "daddr": bytes(ev.daddr),
            "sport": int(ev.sport), "dport": int(ev.dport), "family": int(ev.family),
            "dir": int(ev.dir), "kind": int(ev.kind), "count": int(ev.count),
            "comm": bytes(ev.comm), "netns": int(ev.netns),
        })
    except Exception as e:
        print(f"handler hatasi (tcpev_events): {e}", file=sys.stderr, flush=True)

def rawsock_cb(cpu, data, size):
    try:
        ev = b["rawsock_events"].event(data)
        enqueue("rawsock", int(ev.ts_us), {
            "pid": int(ev.pid), "uid": int(ev.uid), "netns": int(ev.netns),
            "kind": int(ev.kind), "protocol": int(ev.protocol), "comm": bytes(ev.comm),
        })
    except Exception as e:
        print(f"handler hatasi (rawsock_events): {e}", file=sys.stderr, flush=True)

# ------------------------------------------------------------- baslangic anlik goruntusu
def hex_addr(h, v6):
    if not v6:
        return ip4_to_str(int(h, 16))
    words = [int(h[i:i + 8], 16).to_bytes(4, byteorder=sys.byteorder) for i in range(0, 32, 8)]
    return socket.inet_ntop(socket.AF_INET6, b"".join(words))

def parse_proc_net_tcp(path, v6):
    rows = []
    try:
        with open(path, "r", encoding="ascii", errors="replace") as f:
            lines = f.read().splitlines()[1:]
    except OSError:
        return rows
    for ln in lines:
        f = ln.split()
        if len(f) < 10:
            continue
        try:
            la, lp = f[1].split(":")
            ra, rp = f[2].split(":")
            rows.append({"lip": hex_addr(la, v6), "lport": int(lp, 16),
                         "rip": hex_addr(ra, v6), "rport": int(rp, 16),
                         "state": f[3], "uid": int(f[7]), "inode": int(f[9]), "v6": v6})
        except (ValueError, OSError):
            continue
    return rows

def normalize_ip(ip, v6):
    if v6:
        try:
            obj = ipaddress.ip_address(ip)
            if obj.ipv4_mapped is not None:
                return str(obj.ipv4_mapped), "ipv4"
        except ValueError:
            pass
        return ip, "ipv6"
    return ip, "ipv4"

def build_inode_pid_map(wanted):
    found = {}
    if not wanted:
        return found
    try:
        names = os.listdir("/proc")
    except OSError:
        return found
    for name in names:
        if not name.isdigit():
            continue
        fd_dir = f"/proc/{name}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(f"{fd_dir}/{fd}")
            except OSError:
                continue
            if target.startswith("socket:["):
                try:
                    ino = int(target[8:-1])
                except ValueError:
                    continue
                if ino in wanted and ino not in found:
                    found[ino] = int(name)
                    if len(found) == len(wanted):
                        return found
    return found

def take_snapshot():
    rows = parse_proc_net_tcp("/proc/net/tcp", False) + parse_proc_net_tcp("/proc/net/tcp6", True)
    listen_ports = {r["lport"] for r in rows if r["state"] == "0A"}
    estab = [r for r in rows if r["state"] == "01"]
    inode_pid = build_inode_pid_map({r["inode"] for r in estab})
    now_wall = time.time()
    logged = skipped = 0
    for r in estab:
        direction = "inbound" if r["lport"] in listen_ports else "outbound"
        pid = inode_pid.get(r["inode"], 0)
        info = get_proc_info(pid)
        comm = sanitize(info.get("comm") or proc_comm(pid) or "?")
        lip, _ = normalize_ip(r["lip"], r["v6"])
        rip, family = normalize_ip(r["rip"], r["v6"])
        rec = build_rec("snapshot", now_wall, direction, family, lip, r["lport"], rip, r["rport"],
                        pid, r["uid"], comm, info)
        if decide(direction, rec, 0.0, False) != "log":
            skipped += 1
            continue
        store(direction, rec)
        logged += 1
    return logged, skipped

# ------------------------------------------------------------- olay kaybi takibi
LOST = {}
_LOST_REPORTED_TOTAL = 0
_LOST_REPORTED_AT = 0.0

def make_lost_cb(name):
    def cb(lost):
        LOST[name] = LOST.get(name, 0) + int(lost)
    return cb

def report_lost(force=False):
    global _LOST_REPORTED_TOTAL, _LOST_REPORTED_AT
    total = sum(LOST.values())
    if total <= _LOST_REPORTED_TOTAL:
        return
    now = time.time()
    if not force and now - _LOST_REPORTED_AT < 5.0:
        return
    _LOST_REPORTED_AT = now
    _LOST_REPORTED_TOTAL = total
    detail = ", ".join(f"{k}={v}" for k, v in sorted(LOST.items()))
    warn(f"perf tamponu tasti, {total} olay kayboldu ({detail}). --perf-pages degerini artirin.")

def find_libssl():
    multiarch = ("x86_64-linux-gnu", "aarch64-linux-gnu")
    paths = []
    for ver in ("3", "1.1"):
        for base in ("/lib64", "/usr/lib64"):
            paths.append(f"{base}/libssl.so.{ver}")
        for arch in multiarch:
            paths.append(f"/lib/{arch}/libssl.so.{ver}")
            paths.append(f"/usr/lib/{arch}/libssl.so.{ver}")
    for path in paths:
        if os.path.exists(path):
            return path
    try:
        out = subprocess.check_output(["ldconfig", "-p"], text=True, stderr=subprocess.DEVNULL)
        cands = []
        for line in out.splitlines():
            if "libssl.so" in line and "=>" in line:
                cand = line.split("=>")[-1].strip()
                if os.path.exists(cand):
                    cands.append(cand)
        for pref in ("libssl.so.3", "libssl.so.1.1"):
            for cand in cands:
                if os.path.basename(cand) == pref:
                    return cand
        if cands:
            return cands[0]
    except Exception:
        pass
    return None

_EXTRA_FEATS = ("NETNS", "EXEC", "TCPHEALTH")

def compile_bpf():
    if ARGS.no_lifecycle:
        bases = [(["-DNO_LIFECYCLE"], False, False)]
    else:
        bases = []
        if not ARGS.no_bytes:
            bases.append(([], True, True))
        bases.append((["-DNO_BYTES"], True, False))
        bases.append((["-DNO_LIFECYCLE"], False, False))

    common = [f"-DNET_WINDOW_NS={int(ARGS.net_window * 1e9)}ULL", f"-DNET_BURST={ARGS.net_burst}"]
    if not ARGS.no_cmd:
        common.append("-DWITH_CMD")

    user_off = {"NETNS": ARGS.no_netns, "EXEC": ARGS.no_exec, "TCPHEALTH": ARGS.no_tcpev}

    def extras(level):
        # level 0: yalniz kullanicinin kapattiklari | 1: + EXEC | 2: hepsi
        off = [n for n in _EXTRA_FEATS
               if user_off[n] or level >= 2 or (level == 1 and n == "EXEC")]
        return [f"-DNO_{n}" for n in off], {n.lower() for n in _EXTRA_FEATS if n not in off}

    udp0, drops0 = not ARGS.no_udp, not ARGS.no_drops
    tiers = [(udp0, drops0, 0)]
    for lvl in (1, 2):
        if extras(lvl)[0] != extras(lvl - 1)[0]:
            tiers.append((udp0, drops0, lvl))
    if udp0 or drops0:
        tiers.append((False, False, 2))

    attempts = []
    for udp, drops, lvl in tiers:
        feat = ([] if udp else ["-DNO_UDP"]) + ([] if drops else ["-DNO_DROPS"])
        xflags, feats = extras(lvl)
        for flags, life, byt in bases:
            attempts.append((flags + feat + xflags + common, life, byt, udp, drops, feats))

    last = None
    for i, (flags, life, byt, udp, drops, feats) in enumerate(attempts):
        try:
            return (BPF(text=BPF_PROGRAM, cflags=flags), life, byt, udp, drops, feats)
        except Exception as e:
            last = e
            shown = " ".join(f for f in flags if not f.startswith(("-DNET_",))) or "yok"
            warn(f"BPF derlenemedi/baglanamadi (bayraklar: {shown}): {e}")
            if i + 1 < len(attempts):
                nxt = attempts[i + 1]
                if nxt[3:5] != (udp, drops):
                    warn("UDP/drop izleme olmadan deneniyor...")
                elif nxt[5] != feats:
                    warn("ek ozellikler (netns/exec/tcp-saglik) olmadan deneniyor...")
                else:
                    warn("daha dar bir mod deneniyor...")
    raise last

def _kp(sym, fn, ret=False):
    try:
        if ret:
            b.attach_kretprobe(event=sym, fn_name=fn)
        else:
            b.attach_kprobe(event=sym, fn_name=fn)
        return True
    except Exception as e:
        warn(f"{'kretprobe' if ret else 'kprobe'} {sym} eklenemedi: {e}")
        return False

def attach_extra_probes():
    res = {"binds": [], "raw": []}
    if not ARGS.no_binds:
        for sym in ("inet_bind", "inet6_bind"):
            if _kp(sym, "trace_inet_bind"):
                res["binds"].append(sym)
    if not ARGS.no_rawsock:
        for sym in ("inet_create", "inet6_create"):
            if _kp(sym, "trace_inet_create"):
                res["raw"].append(sym)
        if _kp("packet_create", "trace_packet_create"):
            res["raw"].append("packet_create")
    return res

def init_analytics():
    global BASELINE, BEACON, IOCS, GEO, DNS_ANOMALY, ICMP_TRACK
    if ARGS.baseline_file:
        BASELINE = Baseline(ARGS.baseline_file, ARGS.baseline_learn)
    if not ARGS.no_beacon:
        BEACON = BeaconTracker(ARGS.beacon_min_events, ARGS.beacon_jitter)
    if ARGS.ioc_file:
        IOCS = load_ioc_file(ARGS.ioc_file)
    if ARGS.geoip_city or ARGS.geoip_asn:
        GEO = GeoLookup(ARGS.geoip_city, ARGS.geoip_asn)
    if not ARGS.no_dns_anomaly:
        DNS_ANOMALY = DnsAnomaly(allow=ARGS.dns_allow)
    if not ARGS.no_icmp:
        ICMP_TRACK = IcmpTracker()

def attach_net_probes():
    udp_src, drop_src = [], []
    def kp(sym, fn, ret=False):
        try:
            if ret:
                b.attach_kretprobe(event=sym, fn_name=fn)
            else:
                b.attach_kprobe(event=sym, fn_name=fn)
            return True
        except Exception as e:
            warn(f"{'kretprobe' if ret else 'kprobe'} {sym} eklenemedi: {e}")
            return False
            
    if UDP_ON:
        if kp("udp_sendmsg", "trace_udp_sendmsg"):
            udp_src.append("udp_sendmsg")
        if kp("udpv6_sendmsg", "trace_udpv6_sendmsg"):
            udp_src.append("udpv6_sendmsg")
        # Gelen UDP icin kprobe
        if kp("udp_queue_rcv_skb", "trace_udp_queue_rcv_skb"):
            udp_src.append("udp_queue_rcv_skb")
        if kp("udpv6_queue_rcv_skb", "trace_udp_queue_rcv_skb"):
            udp_src.append("udpv6_queue_rcv_skb")

    if DROPS_ON:
        if kp("tcp_conn_request", "trace_conn_request"):
            drop_src.append("accept_queue_full")
        ok = 0
        for sym in ("tcp_v4_syn_recv_sock", "tcp_v6_syn_recv_sock"):
            if kp(sym, "trace_syn_recv_entry") and kp(sym, "trace_syn_recv_return", ret=True):
                ok += 1
        if ok:
            drop_src.append("handshake_failed")
        ok = sum(1 for sym in ("tcp_v4_send_reset", "tcp_v6_send_reset") if kp(sym, "trace_send_reset"))
        if ok:
            drop_src.append("no_listener/reset_sent")
        if kp("tcp_rtx_synack", "trace_rtx_synack"):
            drop_src.append("synack_retransmit")
    return udp_src, drop_src

_SHED_REPORTED = 0
_SHED_AT = 0.0

def report_shed(force=False):
    global _SHED_REPORTED, _SHED_AT
    if not (UDP_ON or DROPS_ON or HEALTH_ON):
        return
    now = time.time()
    if not force and now - _SHED_AT < 5.0:
        return
    _SHED_AT = now
    try:
        names = {1: "udp", 2: "no_listener", 3: "accept_queue_full", 4: "handshake_failed",
                 5: "synack_retransmit", 6: "reset_sent", 7: "udp_in", 8: "tcp_retrans", 9: "tcp_reset"}
        per = {names.get(int(k.value), str(int(k.value))): int(v.shed)
               for k, v in b["rl_budget"].items() if int(v.shed)}
    except Exception:
        return
    SHED.clear()
    SHED.update(per)
    total = sum(per.values())
    if total <= _SHED_REPORTED:
        return
    _SHED_REPORTED = total
    detail = ", ".join(f"{k}={v}" for k, v in sorted(per.items()))
    warn(f"hiz siniri nedeniyle {total} UDP/drop olayi atildi ({detail}). --net-burst/--net-window ayarlayin "
         f"veya kural ile susturun.")

# ---------------------------------------------------------------------- main
def _on_hup(signum, frame):
    global RELOAD
    RELOAD = True

def main():
    global b, LIFECYCLE_ON, BYTES_ON, UDP_ON, DROPS_ON, DNS_ON, LISTEN_ON, HEALTH_ON, EXEC_ON
    global RELOAD, WEBHOOK, METRICS_SRV
    print_banner()
    LOGGERS["outbound"] = make_logger("sniper.outbound", OUT_LOG)
    LOGGERS["inbound"] = make_logger("sniper.inbound", IN_LOG)

    b, LIFECYCLE_ON, BYTES_ON, UDP_ON, DROPS_ON, feats = compile_bpf()
    HEALTH_ON = LIFECYCLE_ON and "tcphealth" in feats
    EXEC_ON = "exec" in feats and not ARGS.no_exec
    NETNS_ON = "netns" in feats

    if (not ARGS.no_udp and not UDP_ON) or (not ARGS.no_drops and not DROPS_ON):
        warn("UDP/drop izleme derlenemedigi icin kapali; yalnizca TCP baglanti izleme calisiyor.")
    if not LIFECYCLE_ON and not ARGS.no_lifecycle:
        warn("yasam dongusu (close kaydi) kapali: tracepoint sock:inet_sock_set_state kullanilamadi.")
    elif LIFECYCLE_ON and not BYTES_ON and not ARGS.no_bytes:
        warn("bayt sayaclari okunamadi (cekirdek < 4.19?); close kayitlarinda bytes_tx/bytes_rx bos olacak.")

    for sym in ("tcp_v4_connect", "tcp_v6_connect"):
        b.attach_kprobe(event=sym, fn_name="trace_connect_entry")
    b.attach_kretprobe(event="tcp_v4_connect", fn_name="trace_connect_v4_return")
    b.attach_kretprobe(event="tcp_v6_connect", fn_name="trace_connect_v6_return")
    b.attach_kretprobe(event="inet_csk_accept", fn_name="trace_accept_return")

    try:
        b.attach_kprobe(event="inet_listen", fn_name="trace_inet_listen")
        LISTEN_ON = True
    except Exception as e:
        warn(f"inet_listen probe eklenemedi: {e}")

    udp_src, drop_src = attach_net_probes()
    UDP_ON = UDP_ON and bool(udp_src)
    DROPS_ON = DROPS_ON and bool(drop_src)
    extra = attach_extra_probes()

    host_sources = []
    if ENABLE_HOST_ENRICHMENT:
        try:
            b.attach_uprobe(name="c", sym="getaddrinfo", fn_name="trace_getaddrinfo")
            host_sources.append("dns")
        except Exception as e:
            warn(f"getaddrinfo probe eklenemedi ({e}); host_guess icin DNS kaynagi yok.")
        libssl = find_libssl()
        if libssl:
            try:
                b.attach_uprobe(name=libssl, sym="SSL_ctrl", fn_name="trace_ssl_ctrl")
                host_sources.append("sni")
            except Exception as e:
                warn(f"SNI probe eklenemedi ({libssl}: {e}); host_guess yalnizca dns olacak.")
        else:
            warn("libssl bulunamadi; SNI probe atlandi, host_guess yalnizca dns olacak.")

    pages = ARGS.perf_pages
    for name, direction, family in (
            ("ipv4_out_events", "outbound", "ipv4"),
            ("ipv6_out_events", "outbound", "ipv6"),
            ("ipv4_in_events", "inbound", "ipv4"),
            ("ipv6_in_events", "inbound", "ipv6"),
    ):
        b[name].open_perf_buffer(make_open_cb(name, direction, family),
                                 page_cnt=pages, lost_cb=make_lost_cb(name))
    b["host_events"].open_perf_buffer(host_cb, page_cnt=pages, lost_cb=make_lost_cb("host_events"))
    if LIFECYCLE_ON:
        b["close_events"].open_perf_buffer(close_cb, page_cnt=pages, lost_cb=make_lost_cb("close_events"))
    if UDP_ON:
        b["udp_events"].open_perf_buffer(udp_cb, page_cnt=pages, lost_cb=make_lost_cb("udp_events"))
        b["udp_in_events"].open_perf_buffer(udp_in_cb, page_cnt=pages, lost_cb=make_lost_cb("udp_in_events"))
    if DROPS_ON:
        b["drop_events"].open_perf_buffer(drop_cb, page_cnt=pages, lost_cb=make_lost_cb("drop_events"))
    if LISTEN_ON or extra["binds"]:
        b["listen_events"].open_perf_buffer(listen_cb, page_cnt=pages, lost_cb=make_lost_cb("listen_events"))
    if EXEC_ON:
        b["exec_events"].open_perf_buffer(exec_cb, page_cnt=pages, lost_cb=make_lost_cb("exec_events"))
    if HEALTH_ON:
        b["tcpev_events"].open_perf_buffer(tcpev_cb, page_cnt=pages, lost_cb=make_lost_cb("tcpev_events"))
    if extra["raw"]:
        b["rawsock_events"].open_perf_buffer(rawsock_cb, page_cnt=pages, lost_cb=make_lost_cb("rawsock_events"))

    # AF_PACKET soketleri: DNS (53/udp), TLS ClientHello, ICMP echo
    def add_sock(kind, make):
        try:
            PKT_SOCKS.append((kind, make()))
            return True
        except Exception as e:
            warn(f"{kind} paket yakalama baslatilamadi ({e}); {kind} kayitlari kapali.")
            return False

    if not ARGS.no_dns:
        DNS_ON = add_sock("dns", open_dns_socket)
    if not ARGS.no_tls:
        add_sock("tls", lambda: open_packet_socket(tls_bpf_program(TLS_PORTS)))
    if not ARGS.no_icmp:
        add_sock("icmp", lambda: open_packet_socket(icmp_bpf_program()))
    if DNS_ON and not UDP_ON:
        warn("UDP akis olaylari yok: DNS kayitlarinda surec (pid/comm) bilinmeyecek.")

    refresh_local_addrs(force=True)
    init_analytics()

    if ARGS.syslog:
        try:
            SINKS.append(make_syslog_sink(ARGS.syslog))
        except Exception as e:
            warn(f"syslog hedefi acilamadi ({ARGS.syslog}): {e}")
    if ARGS.journald:
        s = make_journald_sink()
        if s:
            SINKS.append(s)
    if ARGS.webhook:
        try:
            hdrs = {}
            for h in ARGS.webhook_header:
                k, _, v = h.partition(":")
                hdrs[k.strip()] = v.strip()
            WEBHOOK = WebhookSink(ARGS.webhook, hdrs, all_events=ARGS.webhook_all)
            WEBHOOK.start()
            SINKS.append(WEBHOOK.send)
        except ValueError as e:
            warn(f"webhook kapali: {e}")
    if ARGS.metrics_addr:
        try:
            METRICS_SRV = start_metrics_server(ARGS.metrics_addr)
        except (OSError, ValueError) as e:
            warn(f"metrics sunucusu baslatilamadi ({ARGS.metrics_addr}): {e}")
    signal.signal(signal.SIGHUP, _on_hup)
    def _on_term(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _on_term)   # systemctl stop de temiz kapansin

    print(f"sniper v{VERSION} basladi (monitor-only, format={ARGS.format}).", flush=True)
    print(f"  giden : {OUT_LOG}", flush=True)
    print(f"  gelen : {IN_LOG}", flush=True)
    if ARGS.format == "csv":
        d = "TAB" if CSV_DELIM == "\t" else CSV_DELIM
        print(f"  csv   : ayirac='{d}' bom={ARGS.csv_bom} excel-safe={ARGS.csv_excel_safe}", flush=True)
    print(f"  cmdline: {'kapali (acmak icin --cmd)' if ARGS.no_cmd else 'acik'}", flush=True)
    if ENABLE_HOST_ENRICHMENT:
        print(f"  host_guess kaynaklari: {', '.join(host_sources) if host_sources else 'yok'}"
              f"{' + dns-yaniti' if DNS_ON else ''}"
              f"{' + sni-paket' if any(k == 'tls' for k, _ in PKT_SOCKS) else ''}", flush=True)
    print(f"  yasam dongusu: {'acik' if LIFECYCLE_ON else 'kapali'}"
          f"{' (bayt sayaclari ' + ('acik' if BYTES_ON else 'kapali') + ', tcp-saglik ' + ('acik' if HEALTH_ON else 'kapali') + ')' if LIFECYCLE_ON else ''}",
          flush=True)
    print(f"  udp   : {('acik (' + ', '.join(udp_src) + ')') if UDP_ON else 'kapali'}"
          f" | drop: {('acik (' + ', '.join(drop_src) + ')') if DROPS_ON else 'kapali'}"
          f" | dns: {'acik (AF_PACKET 53/udp)' if DNS_ON else 'kapali'}"
          f" | listen: {'acik' if LISTEN_ON else 'kapali'}"
          f"{' | udp-bind: ' + ','.join(extra['binds']) if extra['binds'] else ''}", flush=True)
    print(f"  v9    : exec={'acik' if EXEC_ON else 'kapali'} netns={'acik' if NETNS_ON else 'kapali'}"
          f" tls={'acik' if any(k == 'tls' for k, _ in PKT_SOCKS) else 'kapali'}"
          f" icmp={'acik' if any(k == 'icmp' for k, _ in PKT_SOCKS) else 'kapali'}"
          f" rawsock={'acik' if extra['raw'] else 'kapali'}", flush=True)
    print(f"  analiz: baseline={'acik' if BASELINE else 'kapali'}"
          f"{' (ogrenme ' + format(max(BASELINE.learn_until - time.time(), 0) / 86400, '.1f') + ' gun kaldi)' if BASELINE and BASELINE.learning() else ''}"
          f" beacon={'acik' if BEACON else 'kapali'} dns-anomali={'acik' if DNS_ANOMALY else 'kapali'}"
          f" ioc={IOCS.count if IOCS else 'kapali'} geoip={'acik' if GEO and GEO.enabled else 'kapali'}", flush=True)
    print(f"  cikti : syslog={'acik' if ARGS.syslog else 'kapali'} journald={'acik' if ARGS.journald else 'kapali'}"
          f" webhook={'acik' if WEBHOOK else 'kapali'} metrics={ARGS.metrics_addr or 'kapali'}", flush=True)
    print(f"  hiz siniri: {ARGS.net_window:g}sn/anahtar, {ARGS.net_burst}/sn/tur", flush=True)
    print(f"  zenginlestirme: {'acik' if ENRICH else 'kapali'} | kurallar: {len(RULES)} "
          f"(varsayilan: {RULES_DEFAULT}) | dedupe: {ARGS.dedupe or 'kapali'} | SIGHUP: yeniden yukle", flush=True)
    print(f"  perf-pages: {pages}", flush=True)

    if not ARGS.no_snapshot:
        try:
            n, skipped = take_snapshot()
            print(f"  snapshot: {n} acik baglanti kaydedildi ({skipped} atlandi; yon tahmindir)", flush=True)
        except Exception as e:
            warn(f"snapshot alinamadi: {e}")
    print(flush=True)

    try:
        while True:
            b.perf_buffer_poll(timeout=POLL_MS)
            drain_packets()
            process_pending()
            flush_dedupe()
            refresh_local_addrs()
            report_lost()
            report_shed()
            housekeeping()
            if RELOAD:
                RELOAD = False
                reload_config()
    except KeyboardInterrupt:
        pass
    finally:
        # Kapanista probe'lari sokerken (BPF.cleanup, atexit) ikinci Ctrl+C yarida kesmesin
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        print("\nkapaniyor (probe'lar birakiliyor, lutfen bekleyin)...", flush=True)
        try:
            drain_packets()
            process_pending(force=True)
            flush_dedupe(force=True)
            while DNS_PENDING:
                _key, txn = DNS_PENDING.popitem(last=False)
                emit_dns(txn, "timeout", [], False, None)
        except Exception as e:
            print(f"kapanista isleme hatasi: {e}", file=sys.stderr, flush=True)
        report_lost(force=True)
        report_shed(force=True)
        housekeeping(force=True)
        if WEBHOOK is not None:
            WEBHOOK.close()
        if METRICS_SRV is not None:
            METRICS_SRV.shutdown()
        logging.shutdown()

if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
    main()