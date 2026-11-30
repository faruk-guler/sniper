# Hızlı komutlar

Sniper çalışmazken ya da onu doğrulamak için kullanılacak hazır tek satırlıklar. Çoğu root gerektirir.

## Bağlantılar ve portlar

```bash
sudo watch -n1 'ss -tulpan'                 # canlı TCP/UDP bağlantıları ve dinleyen portlar (-p için root)
sudo ss -ltnup                              # yalnızca dinleyen TCP/UDP portları + süreç
sudo ss -tnp state established              # kurulu TCP bağlantıları + süreç
```

## ICMP (ping) ve paket izleme

```bash
sudo tcpdump -ni any 'icmp or icmp6'        # gelen-giden ping canlı (-n: ters DNS yok)
sudo tcpdump -ni any 'udp port 53'          # canlı DNS sorguları
```

## Yeni süreçler

```bash
sudo execsnoop-bpfcc                        # Debian/Ubuntu (bpfcc-tools)
sudo /usr/share/bcc/tools/execsnoop         # RHEL (bcc-tools)
```

## Dosya yazımlarını canlı izle (bpftrace)

`vfs_write` çok sık tetiklenir; yoğun sistemlerde CPU yükü oluşturabilir, kısa süreli kullanın (Ctrl+C).
`struct file` erişimi için çekirdek BTF'i (`/sys/kernel/btf/vmlinux`) veya çekirdek başlıkları gerekir.

```bash
sudo bpftrace -e '
kprobe:vfs_write
/comm != "bpftrace" && comm != "sshd" && arg2 > 0/
{
    $file = (struct file *)arg0;
    $name = str($file->f_path.dentry->d_name.name);

    if ($name != "") {
        printf("%s WRITE pid=%-6d uid=%-5d comm=%-16s bytes=%d file=%s\n",
            strftime("%H:%M:%S", nsecs),
            pid, uid, comm, arg2, $name);
    }
}'
```

Not: yalnızca dosya adı (dizin değil) yazdırılır.

## Sniper ile birlikte

```bash
sudo journalctl -u sniper -f                # servis günlüğü (journald)
curl -s 127.0.0.1:9109/metrics              # Prometheus metrikleri
sudo systemctl reload sniper                # kural/IOC yeniden yükle
```
