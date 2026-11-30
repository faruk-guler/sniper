# Sniper v9.0

eBPF/BCC tabanlı, **yalnızca izleyen (monitor-only)** derin ağ bağlantı kaydedici.
Hiçbir trafiği engellemez, değiştirmez; yalnızca kaydeder ve alarm üretir.

<img src="intro/sniper-intro.PNG" alt="Sniper intro" width="800">

github.com/faruk-guler · www.farukguler.com

## İçindekiler

- [Neler yapar](#neler-yapar)
- [Gereksinimler](#gereksinimler)
- [Kurulum (systemd)](#kurulum-systemd)
- [Elle çalıştırma](#elle-çalıştırma)
- [Logları okuma](#logları-okuma)
- [Kural dosyası](#kural-dosyası)
- [IOC listesi](#ioc-listesi)
- [Operasyon](#operasyon)
- [Bilinen sınırlar](#bilinen-sınırlar)
- [Testler ve doğrulama durumu](#testler-ve-doğrulama-durumu)
- [v8 → v9](#v8--v9)

## Neler yapar

| Kayıt (`event`) | Açıklama |
|---|---|
| `open` | Bağlantı açıldı. Giden: connect **denemesi**; gelen: accept. Sonucu `close` kaydındaki `outcome` gösterir |
| `close` | Bağlantı kapandı: süre, bayt, sonuç, `reason`, `retrans`, `srtt_ms`, `snd_cwnd`, `mss`, `bytes_retrans` |
| `snapshot` | Sniper başladığında zaten açık olan bağlantı (yön tahmindir) |
| `repeat` | `--dedupe` ile bastırılan tekrarların özeti |
| `udp` | Giden/gelen UDP (IPv4+IPv6). Gelen UDP'de süreç bilgisi yoktur |
| `dns` | DNS sorgusu + yanıtı, `dns_suspect` bayrakları (long_label, long_name, entropy, null_type, high_rate, txt_burst, nxdomain_burst, many_subdomains) |
| `tls` | ClientHello: SNI, JA3, JA4, sürüm, ALPN (paketten, kütüphaneden bağımsız) |
| `icmp` | ICMP echo; `icmp_suspect=large_payload\|high_rate` |
| `tcp_event` | `retransmit` / `reset_received` |
| `drop` | Gelen tarafta düşen/tamamlanmayan SYN'ler |
| `listen` | Yeni TCP listen veya UDP bind (`proto` alanı) |
| `rawsock` | raw / AF_PACKET / ping soketi oluşturma |
| `exec` | Süreç başlatma (`--log-exec`) |
| `new_peer` | Baseline öğrenmesinden sonra ilk kez görülen (süreç, hedef, port) |
| `beacon` | Düzenli aralıklı bağlantı (C2 yoklaması sezgisi; medyan/MAD) |

Ortak alanlar: zaman, yön, yerel/uzak IP ve port, PID, UID, kullanıcı, süreç adı, exe, `netns`, `ifname`;
isteğe bağlı komut satırı (`--cmd`), host tahmini (`host_guess`: DNS yanıtı, SNI, DNS), servis tahmini, GeoIP/ASN.

Analiz: baseline, beaconing, IOC eşleşmesi, DNS anomali sezgisi, kural eylemi `alert`.
Çıktı: dosya (text/json/csv), journald, syslog, webhook, Prometheus.

## Gereksinimler

Linux (eBPF destekli çekirdek), root yetkisi veya systemd altında gerekli yetenekler.

```bash
# Debian / Ubuntu
sudo apt update
sudo apt install -y python3-bpfcc bpfcc-tools linux-headers-$(uname -r)

# RHEL / Rocky / Alma
sudo dnf install -y bcc-tools python3-bcc kernel-devel-$(uname -r)
```

İsteğe bağlı:

- `--journald` için `python3-systemd` (RHEL: `python3-systemd`)
- `--geoip-city` / `--geoip-asn` için `pip install maxminddb` + MaxMind `.mmdb` dosyaları

## Kurulum (systemd)

Depo düzeni: `sniper.py` kökte, `deploy/` altında servis/logrotate/örnek yapılandırmalar, `intro/` altında görsel.

```bash
sudo install -D sniper.py /opt/sniper/sniper.py
sudo install -D deploy/sniper.service /etc/systemd/system/sniper.service
sudo install -D deploy/sniper.logrotate /etc/logrotate.d/sniper
sudo install -D deploy/sniper.example.rules.json /etc/sniper/rules.json
sudo install -D deploy/ioc.example.txt /etc/sniper/ioc.txt
sudo systemctl daemon-reload
sudo systemctl enable --now sniper
```

Kontrol:

```bash
systemctl status sniper
sudo journalctl -u sniper -f
curl -s 127.0.0.1:9109/metrics | head
```

Kuralları ve IOC'yi yeniden yükle (servisi durdurmadan): `sudo systemctl reload sniper`

Servis varsayılan olarak `--quiet --external-rotate --dedupe 60 --journald` ile çalışır, logları
`/var/log/sniper/`, baseline'ı `/var/lib/sniper/baseline.json` altına yazar.
Kural/IOC dosyasında hata varsa Sniper `2` koduyla çıkar ve systemd bunu yeniden başlatmaz (hatayı `journalctl` gösterir).

## Elle çalıştırma

```bash
sudo python3 sniper.py                       # canlı çıktı, loglar /var/log/sniper
sudo python3 sniper.py --log-dir ./logs      # farklı log dizini
sudo python3 sniper.py --format json         # text | json | csv
sudo python3 sniper.py --cmd                 # komut satırını da kaydet (varsayılan KAPALI, parola içerebilir)
sudo python3 sniper.py --log-loopback        # loopback trafiğini de kaydet
sudo python3 sniper.py --ignore-private --ignore-root
sudo python3 sniper.py --quiet --log-dir /var/log/sniper &   # arka plan; kalıcı kullanım için systemd tercih edin
```

Sık kullanılan seçenekler (tam liste: `python3 sniper.py --help`):

| Grup | Seçenekler |
|---|---|
| Filtre | `--ignore-comm`, `--ignore-port`, `--ignore-private[-inbound]`, `--ignore-root`, `--dedupe SN`, `--config DOSYA` |
| Kapatma | `--no-host`, `--no-udp`, `--no-dns`, `--no-tls`, `--no-icmp`, `--no-drops`, `--no-rawsock`, `--no-binds`, `--no-exec`, `--no-netns`, `--no-tcpev`, `--no-bytes`, `--no-lifecycle`, `--no-snapshot`, `--no-enrich`, `--no-beacon`, `--no-dns-anomaly` |
| TLS | `--tls-ports 443,8443` (en fazla 4), `--tls-inbound` |
| Analiz | `--baseline-file`, `--baseline-learn GÜN` (vars. 7), `--beacon-min-events`, `--beacon-jitter`, `--dns-allow ALANADI`, `--ioc-file`, `--geoip-city`, `--geoip-asn` |
| Çıktı | `--syslog [ADRES]`, `--journald`, `--webhook URL`, `--webhook-header 'Ad: değer'`, `--webhook-all`, `--metrics-addr HOST:PORT` |
| Log | `--max-mb`, `--backups`, `--external-rotate`, `--csv-delimiter`, `--csv-bom`, `--csv-excel-safe` |
| Görünüm | `--quiet`, `--show-cmd`, `--no-color`, `--no-banner` |

> Alan adı tahmini, DNS/SNI eşlemesi için 20 sn'lik önbellek kullanır ve `--no-host` ile kapatılabilir.

## Logları okuma

Dosyalar: `outbound-dump.{log,json,csv}` ve `inbound-dump.{log,json,csv}`.

Text formatında her satır `YYYY-MM-DD HH:MM:SS` ile başlar, ardından kayıt türü gelir
(`OUT`, `IN`, `DNS`, `TLS`, `LISTEN`, `BEACON`, `NEW-PEER`, ...). Sütun konumu kayıt türüne göre değiştiği için
`awk '{print $4}'` gibi konuma bağlı komutlar yerine `grep` veya JSON + `jq` kullanın.

```bash
tail -f /var/log/sniper/outbound-dump.log
grep curl /var/log/sniper/outbound-dump.log
grep ':443' /var/log/sniper/outbound-dump.log
grep -E ' (LISTEN|LISTEN-UDP|RAWSOCK|BEACON|NEW-PEER) ' /var/log/sniper/*.log
```

JSON Lines (`--format json`):

```bash
# alarmlar
jq -c 'select(.alert == true)' /var/log/sniper/outbound-dump.json
# en çok bağlanılan hedefler
jq -r 'select(.event=="open") | .remote_ip' /var/log/sniper/outbound-dump.json | sort | uniq -c | sort -rn | head
# şüpheli DNS
jq -c 'select(.dns_suspect)' /var/log/sniper/outbound-dump.json
```

## Kural dosyası

JSON; **ilk eşleşen kural kazanır**. Bir kuraldaki alanlar VE, listedeki değerler VEYA ile birleşir.
Bilinmeyen anahtar hata verir. Örnek: `deploy/sniper.example.rules.json`

```json
{
  "default": "log",
  "rules": [
    {"action": "ignore", "comm": ["chronyd"], "port": [123]},
    {"action": "alert",  "event": ["listen"], "port": ["1-1023"]},
    {"action": "alert",  "event": ["rawsock"]},
    {"action": "alert",  "event": ["tls"], "ja4": ["t13d*"], "host": ["*.example-bad.test"]},
    {"action": "ignore", "direction": "inbound", "event": ["drop"], "reason": ["no_listener"]}
  ]
}
```

- `action`: `log` | `ignore` | `alert`; `default`: `log` | `ignore`
- Metin alanları (fnmatch deseni): `direction` (out|in), `uid`, `comm`, `exe`, `user`, `unit`, `container`, `host`, `proto` (tcp|udp|icmp), `service`, `reason`, `event`, `ifname`, `geo_cc`, `ja4`
- Sayı alanları (sayı veya `"a-b"`): `port` (hizmet tarafı: giden → uzak, gelen → yerel), `remote_port`, `local_port`
- Ağ alanları: `remote_cidr`, `local_cidr`
- `host`: DNS kaydında `dns_name`, TLS kaydında `tls_sni`, diğerlerinde `host_guess`

## IOC listesi

Satır başına bir IP, CIDR veya alan adı (alt alan adlarını da kapsar); `#` yorumdur. Örnek: `deploy/ioc.example.txt`.
IOC eşleşmesi kuralları ve `--dedupe`'u atlar; kayıt her zaman `alert=true` ile yazılır.

## Operasyon

| Ne | Nasıl |
|---|---|
| Kural/IOC yenile | `sudo systemctl reload sniper` (veya `kill -HUP <pid>`) |
| journald | `--journald` → `journalctl -u sniper -o json-pretty` |
| syslog | `--syslog` (`/dev/log`) veya `--syslog host:port` |
| Webhook | `--webhook URL [--webhook-header 'Authorization: Bearer ...'] [--webhook-all]`; varsayılan olarak yalnızca `alert`/`new_peer`/`beacon` gönderilir |
| Prometheus | `--metrics-addr 127.0.0.1:9109` → `/metrics` (`sniper_events_total`, `sniper_alerts_total`, `sniper_lost_total`, ...) |
| Log döngüsü | `--external-rotate` + `deploy/sniper.logrotate` (günlük, 14 yedek, 500 MB üstünde erken döndürme, sıkıştırma) |

Metrics adresini `127.0.0.1` dışına açacaksanız önüne kimlik doğrulaması/güvenlik duvarı koyun.

## Bilinen sınırlar

- TLS: yalnızca ilk segmentteki ClientHello; bölünmüşse yalnızca SNI (`tls_partial`). ECH ve QUIC görülmez.
- DNS: yalnızca 53. port; DNS-over-TCP/TLS/HTTPS ve mDNS görülmez.
- Giden `open` kaydı bir bağlantı **denemesidir**; sonuç `close` kaydındadır.
- `host_guess` bir tahmindir (öncelik: sni uprobe > sni-paket > dns-yanıtı > dns > dns-ip).
- Gelen UDP softirq bağlamında yakalanır; PID/UID yoktur.
- `--cmd` varsayılan olarak kapalıdır çünkü komut satırı parola içerebilir.

## Testler ve doğrulama durumu

Testler root/bcc gerektirmez (`tests/` dizini depoda bulunmalıdır):

```bash
SNIPER_TEST=1 python3 -I -m unittest discover -s tests
```

- Python tarafı: 45 birim test (DNS, kurallar, anomali, baseline, beacon, IOC, ClientHello/JA3/JA4, paket ayrıştırma,
  cBPF filtreleri, webhook, metrikler, biçimler).
- **eBPF C kodu gerçek çekirdekte derlenip çalıştırılmadı**; yalnızca sahte başlıklarla sözdizimi denetimi yapıldı.
  İlk çalıştırmada uyarılara bakın: derleme başarısız olursa araç otomatik olarak
  `-DNO_NETNS/-DNO_EXEC/-DNO_TCPHEALTH`, ardından UDP/drop'suz kademelere düşer.
- JA4 spesifikasyondan yazıldı; resmi araçla (ör. FoxIO ja4) bir örnek karşılaştırın.
- `inet_bind`, `packet_create`, `tcp_retransmit_skb` / `tcp_receive_reset` tracepoint adları çekirdeğe göre değişebilir.

## v8 → v9

**Düzeltmeler:** `_dns_name` `end` regresyonu (DNS ayrıştırma), `do_listen` IPv4 adresi (4 bayt),
UDP `sport` anahtarı, gelen UDP'de pid/uid `None`, gelen UDP IPv6 (`udpv6_queue_rcv_skb`).

**Yeni kayıt türleri:** `tls`, `icmp`, `tcp_event`, `rawsock`, `exec`, `new_peer`, `beacon`; `listen` artık UDP bind'i de kapsar.
`close` kaydına TCP sağlığı alanları; tüm kayıtlara `netns`, `ifname`; DNS kayıtlarına `dns_suspect`.

**Analiz:** baseline, beaconing, IOC, GeoIP/ASN, kural eylemi `alert`.

**Operasyon:** syslog, journald, webhook, Prometheus, `SIGHUP` ile yeniden yükleme, `--external-rotate`.

## Hızlı komutlar

Sniper'a ek olarak elde tutulacak tek satırlık araçlar için bkz. [fast.md](fast.md).
