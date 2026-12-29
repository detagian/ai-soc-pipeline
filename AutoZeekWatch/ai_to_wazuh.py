"""Lapisan 4: ubah skor AutoZeekWatch menjadi alert JSON bersih untuk Wazuh.

- Membaca anomalies.log (keluaran AutoZeekWatch) terus-menerus.
- Hanya skor >= AMBANG yang dijadikan alert (trafik normal lab ~0.3).
- IP sumber disamarkan dengan HMAC (UU PDP). Peta samaran->asli disimpan
  terpisah di berkas rahasia, hanya untuk keperluan Lapisan 5.
- Jenis serangan (attack_type) ditentukan dari pola port yang anomali.
- Severity high butuh skor tinggi DAN bukti berulang, sebab skor KitNET jenuh
  (hampir semua anomali bernilai sama) sehingga skor saja tidak membedakan.
- Explainable AI ringan: tiap alert diberi kolom "alasan" yang menyebut sinyal
  utama (berapa port berbeda, berapa login gagal) agar analis tahu dasar alert.
- Pendamping AI: aturan login gagal berulang dari ssh.log Zeek, karena skor AI
  untuk brute force tidak terpisah dari SSH normal. Kolom detector pada alert
  membedakan sumbernya: "ai" atau "aturan_ssh".
Kode ini buatan kelompok, bukan bagian dari AutoZeekWatch (MIT).
"""
import ast
import hashlib
import hmac
import json
import os
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

SUMBER = os.environ.get("ANOMALIES", "/data/anomalies.log")
SSH_LOG = os.environ.get("SSH_LOG", "/zeek/ssh.log")
ALERT = os.environ.get("ALERTS", "/data/alerts/ai_alerts.json")
RAHASIA = os.environ.get("SECRET_DIR", "/data/private")
AMBANG = float(os.environ.get("AMBANG", "1000"))
POLL = float(os.environ.get("POLL", "0.5"))          # detik; selang baca log
JEDA = int(os.environ.get("JEDA", "30"))              # detik; redam alert berulang per IP + jenis
JENDELA = int(os.environ.get("JENDELA", "10"))        # detik; jendela bukti per IP
MIN_PORT_SCAN = int(os.environ.get("MIN_PORT_SCAN", "10"))   # port berbeda -> high
MIN_BRUTE = int(os.environ.get("MIN_BRUTE", "3"))            # koneksi SSH anomali -> high
SKOR_HIGH = float(os.environ.get("SKOR_HIGH", "1e6"))
JENDELA_SSH = int(os.environ.get("JENDELA_SSH", "60"))       # detik
GAGAL_MEDIUM = int(os.environ.get("GAGAL_MEDIUM", "3"))      # login gagal per IP -> medium
GAGAL_HIGH = int(os.environ.get("GAGAL_HIGH", "5"))          # dan >= 2 koneksi -> high
ABAIKAN = set(os.environ.get("ABAIKAN", "172.30.0.20").split(","))


def kunci():
    os.makedirs(RAHASIA, exist_ok=True)
    p = os.path.join(RAHASIA, "hmac.key")
    if not os.path.exists(p):
        with open(p, "w") as f:
            f.write(secrets.token_hex(32))
        os.chmod(p, 0o600)
    return open(p).read().strip().encode()


def samarkan(ip, k, peta, path):
    alias = "host-" + hmac.new(k, ip.encode(), hashlib.sha256).hexdigest()[:10]
    if alias not in peta:
        peta[alias] = ip
        with open(path, "w") as f:
            json.dump(peta, f)
        os.chmod(path, 0o600)
    return alias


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


def waktu_log(baris):
    return datetime.strptime(baris[:23], "%Y-%m-%d %H:%M:%S,%f").timestamp()


def nilai(port, skor, bukti):
    """Tentukan (attack_type, severity) dari bukti: deque (waktu, port) satu IP."""
    ports = {p for _, p in bukti}
    detik = max(1, int(bukti[-1][0] - bukti[0][0])) if len(bukti) > 1 else 1
    if port == 22 and len(ports) < 3:    # hanya SSH, bukan bagian dari scan
        jenis, n = "brute_force", sum(1 for _, p in bukti if p == 22)
        cukup = n >= MIN_BRUTE
        alasan = f"{n} koneksi SSH anomali dalam {detik}s"
    else:
        jenis = "port_scan"
        cukup = len(ports) >= MIN_PORT_SCAN
        alasan = f"{len(ports)} port berbeda disentuh dalam {detik}s"
    return jenis, "high" if skor >= SKOR_HIGH and cukup else "medium", alasan


def proses(baris, bukti, terakhir):
    """Ubah baris log menjadi daftar (ip, port, skor, jenis, severity)."""
    anomali = []
    for b in baris:
        if "conn: {" not in b:
            continue
        try:
            t = waktu_log(b)
            d = ast.literal_eval(b.split("conn: ", 1)[1].strip())
            skor = float(d.get("anomaly_score", 0))
        except (ValueError, SyntaxError):
            continue
        ip = d.get("id.orig_h")
        if ip not in ABAIKAN and skor >= AMBANG:
            anomali.append((t, ip, d.get("id.resp_p"), skor))

    keluar = {}      # satu alert per IP + jenis tiap putaran, severity tertinggi
    for t, ip, port, skor in anomali:
        q = bukti[ip]
        q.append((t, port))
        while q and t - q[0][0] > JENDELA:
            q.popleft()
        jenis, sev, alasan = nilai(port, skor, q)
        t_lama, sev_lama = terakhir.get((ip, jenis), (float("-inf"), None))
        naik = sev == "high" and sev_lama == "medium"
        if t - t_lama < JEDA and not naik:   # kenaikan severity tidak diredam
            continue
        terakhir[(ip, jenis)] = (t, sev)
        keluar[(ip, jenis)] = (ip, port, skor, jenis, sev, alasan)
    return list(keluar.values())


def proses_ssh(baris, bukti, terakhir, now):
    """Aturan login gagal berulang. Hasil: daftar (ip, jumlah_gagal, severity)."""
    keluar = {}
    for b in baris:
        try:
            d = json.loads(b)
            ip, t = d["id.orig_h"], float(d["ts"])
        except (ValueError, KeyError, TypeError):
            continue
        # auth_success tidak ada bila Zeek tidak bisa memastikan: tidak dihitung
        gagal = d.get("auth_attempts") or 0
        if d.get("auth_success") is True:
            gagal -= 1
        elif d.get("auth_success") is None:
            gagal = 0
        if ip in ABAIKAN or gagal <= 0:
            continue
        q = bukti[ip]
        q.append((t, gagal))
        baru = max(w for w, _ in q)
        q[:] = [x for x in q if baru - x[0] <= JENDELA_SSH]
        total = sum(g for _, g in q)
        if total < GAGAL_MEDIUM:
            continue
        sev = "high" if total >= GAGAL_HIGH and len(q) >= 2 else "medium"
        alasan = f"{total} login gagal dari {len(q)} koneksi dalam <= {JENDELA_SSH}s"
        t_lama, sev_lama = terakhir.get(ip, (float("-inf"), None))
        if now - t_lama < JEDA and not (sev == "high" and sev_lama == "medium"):
            continue
        terakhir[ip] = (now, sev)
        keluar[ip] = (ip, total, sev, alasan)
    return list(keluar.values())


def main():
    k = kunci()
    os.makedirs(os.path.dirname(ALERT) or ".", exist_ok=True)
    peta_path = os.path.join(RAHASIA, "ip_map.json")
    peta = json.load(open(peta_path)) if os.path.exists(peta_path) else {}
    bukti, terakhir, pos = defaultdict(deque), {}, posisi_awal(SUMBER)
    bukti_ssh, terakhir_ssh, pos_ssh = defaultdict(list), {}, posisi_awal(SSH_LOG)

    def kirim(ip, port, jenis, sev, detektor, **lain):
        alert = {
            "integration": "ai_soc",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_masked": samarkan(ip, k, peta, peta_path),
            "dst_port": port,
            "attack_type": jenis,
            "severity": sev,
            "detector": detektor,
            **lain,
        }
        with open(ALERT, "a") as f:
            f.write(json.dumps(alert) + "\n")
        print("ALERT", alert["src_masked"], jenis, sev, detektor, lain, flush=True)

    print(f"Jembatan AI->Wazuh jalan. Ambang={AMBANG}", flush=True)
    if os.path.exists(os.path.dirname(SSH_LOG) or "."):
        print(f"Aturan login gagal aktif: {SSH_LOG}", flush=True)
    else:
        print(f"PERINGATAN: folder {SSH_LOG} tidak ada, aturan login gagal MATI", flush=True)
    while True:
        baris, pos = baca_baru(SUMBER, pos)
        for ip, port, skor, jenis, sev, alasan in proses(baris, bukti, terakhir):
            kirim(ip, port, jenis, sev, "ai", alasan=alasan, anomaly_score=round(skor, 2))
        baris, pos_ssh = baca_baru(SSH_LOG, pos_ssh)
        for ip, total, sev, alasan in proses_ssh(baris, bukti_ssh, terakhir_ssh, time.time()):
            kirim(ip, 22, "brute_force", sev, "aturan_ssh", alasan=alasan, failed_logins=total)
        time.sleep(POLL)


if __name__ == "__main__":
    main()
