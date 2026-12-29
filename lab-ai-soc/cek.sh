#!/usr/bin/env bash
# Uji Tahap 2: port scan ke korban, lalu pastikan Zeek mencatatnya.
cd "$(dirname "$0")" || exit 1
LOG=logs/zeek/conn.log
echo "1) Port scan dari attacker ke victim..."
docker exec attacker nmap -sS -p 1-1000 172.30.0.20 || exit 1
echo "2) Menunggu Zeek menulis log (15 detik)..."
sleep 15
[ -f "$LOG" ] || { echo "GAGAL: $LOG belum ada. Cek: docker logs zeek"; exit 1; }
python3 - "$LOG" <<'P'
import json, sys
ports = set()
for line in open(sys.argv[1]):
    try:
        r = json.loads(line)
    except ValueError:
        continue
    if r.get("id.orig_h") == "172.30.0.10":
        ports.add(r.get("id.resp_p"))
print(f"Port berbeda dari attacker yang tercatat Zeek: {len(ports)}")
if len(ports) > 100:
    print("BERHASIL: Lapisan 1 berjalan.")
else:
    print("BELUM: port yang tercatat terlalu sedikit. Cek: docker logs zeek")
    sys.exit(1)
P
