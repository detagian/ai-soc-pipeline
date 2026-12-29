"""Lapisan 5: SOAR graduated response untuk lab terisolasi.

Membaca alert AI (alerts/ai_alerts.json), lalu menerapkan respons bertingkat:
  - severity medium  -> ESCALATE_HITL  (masuk antrean analis, tidak diblokir)
  - severity high     -> BLOCK          (iptables DROP di server korban)
Perlindungan:
  - whitelist: IP penting tidak pernah diblokir
  - rollback: blokir otomatis dibuka setelah TIMEOUT detik, dan juga saat responder dihentikan
IP asli diambil dari peta rahasia (private/ip_map.json), bukan dari alert.
Dijalankan di host VM; memblokir lewat `docker exec <korban> iptables`.
Kode buatan kelompok, hanya untuk lab terisolasi.
"""
import json
import os
import signal
import subprocess
import time
from datetime import datetime, timezone

ALERT = os.environ.get("ALERTS", os.path.expanduser("~/AutoZeekWatch/alerts/ai_alerts.json"))
MAP = os.environ.get("MAP", os.path.expanduser("~/AutoZeekWatch/private/ip_map.json"))
HITL = os.environ.get("HITL", os.path.expanduser("~/AutoZeekWatch/hitl_queue.json"))
LOG = os.environ.get("RLOG", os.path.expanduser("~/AutoZeekWatch/responder.log"))
KORBAN = os.environ.get("VICTIM", "victim")
POLL = float(os.environ.get("POLL", "0.5"))           # detik; selang baca alert
TIMEOUT = int(os.environ.get("TIMEOUT", "120"))       # detik; rollback otomatis
WHITELIST = set(os.environ.get("WHITELIST", "172.30.0.1,172.30.0.11,172.30.0.20").split(","))


def catat(pesan):
    baris = f"{datetime.now(timezone.utc).isoformat()} {pesan}"
    print(baris, flush=True)
    with open(LOG, "a") as f:
        f.write(baris + "\n")


def iptables(args):
    """True bila perintah berhasil."""
    try:
        r = subprocess.run(["docker", "exec", KORBAN, "iptables", *args],
                           capture_output=True, text=True)
    except OSError as e:
        catat(f"GAGAL iptables: {e}")
        return False
    if r.returncode and args[0] != "-C":
        catat(f"GAGAL iptables {' '.join(args)}: {r.stderr.strip()}")
    return r.returncode == 0


def blokir(ip):
    aturan = ["INPUT", "-s", ip, "-j", "DROP"]
    if iptables(["-C", *aturan]) or iptables(["-I", *aturan]):
        catat(f"BLOCK {ip} (rollback dalam {TIMEOUT}s)")
        return True
    return False


def buka(ip):
    aturan = ["INPUT", "-s", ip, "-j", "DROP"]
    if not iptables(["-C", *aturan]) or iptables(["-D", *aturan]):
        catat(f"UNBLOCK {ip} (rollback otomatis)")
        return True
    return False


def baca_baru(path, pos):
    """Kembalikan (baris utuh yang baru, posisi). Aman bila berkas dikosongkan ulang."""
    if not os.path.exists(path):
        return [], 0
    if os.path.getsize(path) < pos:      # berkas dibuat ulang (mis. infer.py restart)
        pos = 0
    with open(path, "rb") as f:
        f.seek(pos)
        data = f.read()
    utuh = data[:data.rfind(b"\n") + 1]  # baris yang belum selesai ditulis ditunda
    return utuh.decode("utf-8", "replace").splitlines(), pos + len(utuh)


def posisi_awal(path):
    """Mulai dari akhir berkas supaya data lama tidak diproses ulang saat restart."""
    if os.environ.get("BACA_AWAL") == "1" or not os.path.exists(path):
        return 0
    return os.path.getsize(path)


def tangani(a, peta, diblokir):
    ip = peta.get(a.get("src_masked"))
    if not ip:
        catat(f"LEWATI {a.get('src_masked')} (tidak ada di peta IP)")
        return
    if ip in WHITELIST:
        catat(f"SKIP {ip} (whitelist)")
        return
    if a.get("severity") == "high":
        if ip in diblokir or blokir(ip):
            diblokir[ip] = time.time() + TIMEOUT
        return
    tiket = {"time": a.get("timestamp"), "src_masked": a.get("src_masked"),
             "attack_type": a.get("attack_type"), "detector": a.get("detector"),
             "alasan": a.get("alasan"),
             "failed_logins": a.get("failed_logins"),
             "anomaly_score": a.get("anomaly_score"), "status": "PENDING_REVIEW"}
    with open(HITL, "a") as f:
        f.write(json.dumps(tiket) + "\n")
    catat(f"ESCALATE_HITL {a.get('src_masked')} (menunggu analis)")


def berhenti(*_):
    raise KeyboardInterrupt


def main():
    signal.signal(signal.SIGTERM, berhenti)
    diblokir, peta = {}, {}              # diblokir: ip -> waktu kedaluwarsa
    pos = posisi_awal(ALERT)
    catat(f"Responder jalan. whitelist={sorted(WHITELIST)} timeout={TIMEOUT}s")
    try:
        while True:
            baris, pos = baca_baru(ALERT, pos)
            if baris and os.path.exists(MAP):
                try:
                    with open(MAP) as f:
                        peta = json.load(f)
                except ValueError:
                    catat("GAGAL membaca peta IP, memakai peta sebelumnya")
            for b in baris:
                try:
                    a = json.loads(b)
                except ValueError:
                    continue
                tangani(a, peta, diblokir)
            now = time.time()
            for ip, exp in list(diblokir.items()):
                if now >= exp and buka(ip):
                    del diblokir[ip]
            time.sleep(POLL)
    except KeyboardInterrupt:
        catat("Responder dihentikan, membuka semua blokir")
    finally:
        for ip in list(diblokir):
            buka(ip)


if __name__ == "__main__":
    main()
