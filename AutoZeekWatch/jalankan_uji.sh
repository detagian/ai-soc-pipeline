#!/usr/bin/env bash
# Skenario uji lab AI-SOC. Semua di lingkungan terisolasi (jaringan internal).
#
#   bash jalankan_uji.sh                 -> deteksi (precision/recall/F1/FPR, MTTD)
#       Hentikan dulu responder supaya serangan tidak ikut terblokir.
#   MODE=respons bash jalankan_uji.sh    -> respons (MTTR); responder HARUS jalan.
#
# Variabel:
#   RONDE=5            jumlah ronde skenario dasar
#   EVASION=1          tambah 1 ronde uji ketahanan: scan lambat + brute force pelan
#   BRUTE_PANJANG=0    1 = daftar sandi panjang (brute force realistis, uji "menang balapan")
#   JEDA_UJI           jeda antarserangan (deteksi 20 dtk; respons 170 dtk utk tunggu rollback)
# Pipeline AI (autozeekwatch) dan ai_to_wazuh.py tetap jalan di kedua mode.
set -u
MODE="${MODE:-deteksi}"
EVASION="${EVASION:-1}"
BRUTE_PANJANG="${BRUTE_PANJANG:-0}"
VICTIM=172.30.0.20
DIR="${DIR:-$HOME/AutoZeekWatch}"
case "$MODE" in
  deteksi) RONDE="${RONDE:-5}"; JEDA_UJI="${JEDA_UJI:-20}";  EP="$DIR/episodes.csv" ;;
  respons) RONDE="${RONDE:-3}"; JEDA_UJI="${JEDA_UJI:-170}"; EP="$DIR/episodes_respons.csv" ;;
  *) echo "MODE harus deteksi atau respons"; exit 1 ;;
esac
if pgrep -f '^[^ ]*python[0-9.]* ([^ ]*/)?responder\.py' >/dev/null; then HIDUP=1; else HIDUP=0; fi
if [ "$MODE" = deteksi ] && [ "$HIDUP" = 1 ]; then
  echo "Responder masih jalan. Hentikan dulu (Ctrl+C di tabnya)."; exit 1
fi
if [ "$MODE" = respons ] && [ "$HIDUP" = 0 ]; then
  echo "Responder belum jalan. Jalankan dulu: python3 responder.py"; exit 1
fi

# Daftar sandi: pendek (cepat) atau panjang (brute force realistis, sandi benar di akhir)
if [ "$BRUTE_PANJANG" = 1 ]; then
  docker exec attacker bash -c '
    { for i in $(seq 1 300); do echo "sandi_salah_$i"; done; echo lab123; } > /tmp/pass.txt'
else
  docker exec attacker bash -c 'printf "admin\n123456\npassword\nroot\nqwerty\nletmein\nlab123\ntoor\n" > /tmp/pass.txt' \
    || { echo "Container attacker tidak jalan."; exit 1; }
fi
if [ "$MODE" = deteksi ]; then
  echo "Membersihkan blokir sisa..."
  docker exec victim iptables -F INPUT
fi
echo "type,start,end" > "$EP"

trafik_normal() {   # benign: web + ssh sah + beberapa salah ketik sandi (bukan serangan)
  docker exec client bash -c '
    V='"$VICTIM"'
    for i in $(seq 1 20); do curl -s -o /dev/null http://$V/; done
    for i in $(seq 1 5); do curl -s -o /dev/null http://$V/tidak-ada-$i; curl -s -I -o /dev/null http://$V/; done
    S="ssh -o StrictHostKeyChecking=no labuser@$V"
    for i in $(seq 1 6); do sshpass -p lab123 $S true 2>/dev/null; done
    sshpass -p lab123 $S "ls -la /etc; sleep 2" >/dev/null 2>&1
    sshpass -p salahketik1 $S true 2>/dev/null    # pengguna sah salah ketik 2x
    sshpass -p salahketik2 $S true 2>/dev/null
    sshpass -p lab123 $S true 2>/dev/null; true'
}

serang() {  # serang <jenis> <timeout> <perintah...>
  local jenis=$1 bts=$2 s; shift 2
  echo " - $jenis"
  s=$(date +%s)
  docker exec attacker timeout "$bts" "$@" >/dev/null 2>&1
  echo "$jenis,$s,$(date +%s)" >> "$EP"
  sleep "$JEDA_UJI"
}

for r in $(seq 1 "$RONDE"); do
  echo "=== Ronde $r/$RONDE ($MODE) ==="
  echo " - trafik normal (web + ssh)"
  trafik_normal
  serang port_scan   60 nmap -sS -p 1-300 "$VICTIM"
  serang brute_force 90 hydra -l labuser -P /tmp/pass.txt -t 4 "ssh://$VICTIM"
done

# Ronde ketahanan (evasion): laju lambat untuk menguji apakah tetap terdeteksi.
if [ "$EVASION" = 1 ]; then
  echo "=== Ronde ketahanan: scan lambat + brute force pelan ($MODE) ==="
  echo " - trafik normal (web + ssh)"
  trafik_normal
  # scan lambat: -T1 + sedikit port, menyebar dalam waktu
  serang port_scan 120 nmap -sS -T1 -p 20-40 "$VICTIM"
  # brute force pelan: 1 thread, jeda antarpercobaan
  serang brute_force 120 hydra -l labuser -P /tmp/pass.txt -t 1 -W 3 "ssh://$VICTIM"
fi

echo "Selesai. Episode tersimpan di $EP"
cat "$EP"
