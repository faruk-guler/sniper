# Sniper v9.0

eBPF/BCC tabanlı, yalnızca izleyen (monitor-only) ağ bağlantı kaydedici.

## v8 → v9

**Düzeltmeler:** `_dns_name` `end` regresyonu (DNS ayrıştırma), `do_listen` IPv4 adresi (4 bayt),
UDP `sport` anahtarı (`dport == 53`), gelen UDP'de pid/uid `None`, gelen UDP IPv6 (`udpv6_queue_rcv_skb`).

**Yeni kayıt türleri:** `tls` (SNI/JA3/JA4/ALPN, paketten), `icmp`, `tcp_event` (retransmit/reset),
`rawsock`, `exec` (`--log-exec`), `new_peer` (baseline), `beacon`; `listen` artık UDP bind'i de kapsar (`proto`).
`close` kaydına `srtt_ms`, `snd_cwnd`, `mss`, `bytes_retrans`; tüm kayıtlara `netns`, `ifname`.
DNS kayıtlarına `dns_suspect` (long_label, long_name, entropy, null_type, high_rate, txt_burst, nxdomain_burst, many_subdomains).

**Analiz:** baseline (`--baseline-file`, `--baseline-learn GÜN`), beaconing (medyan/MAD), IOC (`--ioc-file`),
GeoIP/ASN (`--geoip-city`, `--geoip-asn`), kural eylemi `alert`.

**Operasyon:** syslog (`--syslog`), journald (`--journald`), webhook (`--webhook`, `--webhook-header`, `--webhook-all`),
Prometheus (`--metrics-addr 127.0.0.1:9109`), `SIGHUP` ile kural/IOC yeniden yükleme, `--external-rotate` (logrotate).

## Kurulum

    sudo apt install python3-bpfcc bpfcc-tools linux-headers-$(uname -r)
    sudo install -D sniper.py /opt/sniper/sniper.py
    sudo install -D deploy/sniper.service /etc/systemd/system/sniper.service
    sudo install -D deploy/sniper.logrotate /etc/logrotate.d/sniper
    sudo install -D deploy/sniper.example.rules.json /etc/sniper/rules.json
    sudo install -D deploy/ioc.example.txt /etc/sniper/ioc.txt
    sudo systemctl daemon-reload && sudo systemctl enable --now sniper

Kuralları yenile: `sudo systemctl reload sniper`.

## Testler (root/bcc gerekmez)

    SNIPER_TEST=1 python3 -I -m unittest discover -s tests

## Doğrulama durumu

* Python tarafı: 45 birim test (DNS, kurallar, anomali, baseline, beacon, IOC, ClientHello/JA3/JA4, paket ayrıştırma,
  cBPF filtreleri bir yorumlayıcıda, webhook, metrikler, biçimler).
* **eBPF C kodu gerçek çekirdekte DERLENİP ÇALIŞTIRILMADI** (burada bcc/çekirdek yok); yalnızca sahte başlıklarla
  sözdizimi denetimi yapıldı. İlk çalıştırmada uyarılara bakın: derleme başarısız olursa araç otomatik olarak
  `-DNO_NETNS/-DNO_EXEC/-DNO_TCPHEALTH`, sonra UDP/drop'suz kademelere düşer.
* JA4 spesifikasyondan yazıldı; resmi araçla (ör. FoxIO ja4) bir örnek karşılaştırın.
* `inet_bind`, `packet_create`, `tcp_retransmit_skb`/`tcp_receive_reset` tracepoint adları çekirdeğe göre değişebilir.
