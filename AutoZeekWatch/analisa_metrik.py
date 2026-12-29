"""Menghitung metrik deteksi dari log lab AI-SOC.

Masukan:
  anomalies.log         : skor per koneksi (keluaran AutoZeekWatch)
  episodes.csv          : type,start,end (epoch), MODE=deteksi -> metrik & MTTD
  episodes_respons.csv  : idem, MODE=respons (responder hidup) -> MTTR
  responder.log         : waktu BLOCK (untuk MTTR)
  alerts/ai_alerts.json : alert aturan login gagal (detector=aturan_ssh)
  private/ip_map.json   : peta samaran -> IP asli
Metrik per koneksi hanya menilai model AI. Aturan SSH dinilai per episode.
Label koneksi:
  dari penyerang -> jenis episode yang sedang berjalan; port selain 22 selalu
                    port_scan. Port 22 saat scan TIDAK dihitung brute force.
                    Di luar episode deteksi: tidak dinilai.
  dari klien     -> benign
Prediksi: anomaly_score >= AMBANG dianggap terdeteksi.
"""
import ast
import csv
import json
import os
import sys
from calendar import timegm
from datetime import datetime

AMBANG = float(os.environ.get("AMBANG", "1000"))
ATTACKER = os.environ.get("ATTACKER", "172.30.0.10")
CLIENT = os.environ.get("CLIENT", "172.30.0.11")
TUNDA = 30        # detik; toleransi keterlambatan log setelah episode selesai
BATAS_BLOK = 60   # detik; BLOCK yang lebih lama dari ini bukan respons episode itu


def ke_epoch(s):
    return timegm(datetime.strptime(s, "%Y-%m-%d %H:%M:%S,%f").timetuple())


def baca_koneksi(path):
    out = []
    for b in open(path):
        if " conn: {" not in b:
            continue
        try:
            t = ke_epoch(b[:23])
            d = ast.literal_eval(b.split("conn: ", 1)[1].strip())
        except (ValueError, SyntaxError):
            continue
        out.append((t, d.get("id.orig_h"), d.get("id.resp_p"), float(d.get("anomaly_score", 0))))
    return out


def baca_episode(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return sorted(((r["type"], float(r["start"]), float(r["end"]))
                       for r in csv.DictReader(f)
                       if r["type"] in ("port_scan", "brute_force")), key=lambda e: e[1])


def baca_blok(path):
    out = []
    if os.path.exists(path):
        for b in open(path):
            k = b.split()
            if len(k) >= 3 and k[1] == "BLOCK" and k[2] == ATTACKER:
                try:
                    out.append(datetime.fromisoformat(k[0]).timestamp())
                except ValueError:
                    pass
    return sorted(out)


def baca_alert_ssh(alert="alerts/ai_alerts.json", peta="private/ip_map.json"):
    """[(waktu, ip)] alert dari aturan login gagal."""
    if not (os.path.exists(alert) and os.path.exists(peta)):
        return []
    with open(peta) as f:
        m = json.load(f)
    out = []
    for b in open(alert):
        try:
            a = json.loads(b)
            if a.get("detector") == "aturan_ssh":
                out.append((datetime.fromisoformat(a["timestamp"]).timestamp(), m.get(a["src_masked"])))
        except (ValueError, KeyError):
            continue
    return out


def label(t, src, port, eps):
    if src == CLIENT:
        return "benign"
    if src != ATTACKER:
        return None
    mulai = [e for e in eps if int(e[1]) <= t]
    if not mulai or t > mulai[-1][2] + TUNDA:
        return None
    return "brute_force" if mulai[-1][0] == "brute_force" and port == 22 else "port_scan"


def deteksi_pertama(konx, eps):
    """Untuk tiap episode: waktu deteksi pertama, atau None."""
    out = []
    for i, (tipe, mulai, selesai) in enumerate(eps):
        batas = selesai + TUNDA
        if i + 1 < len(eps):
            batas = min(batas, eps[i + 1][1])
        hits = [t for t, src, port, skor in konx
                if src == ATTACKER and skor >= AMBANG and int(mulai) <= t <= batas
                and (tipe == "port_scan" or port == 22)]
        out.append(min(hits) if hits else None)
    return out


def deteksi_aturan(ssh, eps):
    """Untuk tiap episode brute force: alert aturan SSH pertama, atau None."""
    out = []
    for i, (tipe, mulai, selesai) in enumerate(eps):
        batas = selesai + TUNDA
        if i + 1 < len(eps):
            batas = min(batas, eps[i + 1][1])
        hits = [t for t, ip in ssh if ip == ATTACKER and mulai <= t <= batas]
        out.append(min(hits) if hits and tipe == "brute_force" else None)
    return out


def gabung(a, b):
    """Deteksi paling awal dari dua detektor."""
    return [min((t for t in x if t is not None), default=None) for x in zip(a, b)]


def hitung_mttr(deteksi, blocks):
    """Selisih deteksi -> BLOCK, hanya bila BLOCK terjadi dalam BATAS_BLOK detik."""
    out = []
    for d in deteksi:
        cocok = [b for b in blocks if d is not None and d <= b <= d + BATAS_BLOK]
        if cocok:
            out.append(min(cocok) - d)
    return out


def rasio(a, b):
    return a / b if b else float("nan")


def avg(x):
    return rasio(sum(x), len(x))


def hitung(data, ambang):
    """data: [(label, skor)] -> (tp, fp, fn, tn, per_tipe)"""
    tp = fp = fn = tn = 0
    per_tipe = {"port_scan": [0, 0], "brute_force": [0, 0]}
    for lab, skor in data:
        flag = skor >= ambang
        if lab == "benign":
            fp, tn = fp + flag, tn + (not flag)
        else:
            tp, fn = tp + flag, fn + (not flag)
            per_tipe[lab][0] += flag
            per_tipe[lab][1] += 1
    return tp, fp, fn, tn, per_tipe


def main():
    konx = baca_koneksi(sys.argv[1] if len(sys.argv) > 1 else "anomalies.log")
    eps = baca_episode("episodes.csv")
    if not eps:
        sys.exit("episodes.csv kosong/tidak ada. Jalankan dulu: bash jalankan_uji.sh")
    berlabel = [(label(t, src, port, eps), skor) for t, src, port, skor in konx]
    data = [x for x in berlabel if x[0]]
    tp, fp, fn, tn, per_tipe = hitung(data, AMBANG)
    prec, rec, fpr = rasio(tp, tp + fp), rasio(tp, tp + fn), rasio(fp, fp + tn)
    f1 = rasio(2 * tp, 2 * tp + fp + fn)
    r_scan, r_brute = (rasio(*per_tipe[k]) for k in ("port_scan", "brute_force"))
    macro = (r_scan + r_brute) / 2

    det = deteksi_pertama(konx, eps)
    ssh = baca_alert_ssh()
    det_ssh = deteksi_aturan(ssh, eps)
    det_gab = gabung(det, det_ssh)
    awal, akhir = eps[0][1], eps[-1][2] + TUNDA
    fp_ssh = sum(1 for t, ip in ssh if ip == CLIENT and awal <= t <= akhir)

    def mttd_dari(ds):
        return avg([max(0, d - e[1]) for d, e in zip(ds, eps) if d is not None])

    mttd, mttd_gab = mttd_dari(det), mttd_dari(det_gab)

    def per_episode(ds, jenis):
        n = [d is not None for d, e in zip(ds, eps) if e[0] == jenis]
        return sum(n), len(n)

    eps_r = baca_episode("episodes_respons.csv")
    mttr = hitung_mttr(gabung(deteksi_pertama(konx, eps_r), deteksi_aturan(ssh, eps_r)),
                       baca_blok("responder.log"))

    print(f"=== METRIK MODEL AI, PER KONEKSI (ambang={AMBANG:g}) ===")
    print(f"Koneksi dinilai : TP={tp} FP={fp} FN={fn} TN={tn}"
          f"  (tidak dinilai: {len(berlabel) - len(data)})")
    print(f"Precision : {prec:.3f}")
    print(f"Recall    : {rec:.3f}  (didominasi jenis dengan koneksi terbanyak)")
    print(f"Recall rata-rata per jenis : {macro:.3f}")
    print(f"F1-Score  : {f1:.3f}")
    print(f"FPR       : {fpr:.3f}")
    for k, (n, tot) in per_tipe.items():
        print(f"Recall {k:12s}: {rasio(n, tot):.3f}  ({n}/{tot} koneksi)")

    print("\n=== PENGARUH AMBANG ===")
    print("ambang      recall_scan  recall_brute  FPR")
    for a in sorted({0.3, 0.5, 1, 10, 100, 1000, 1e6, AMBANG}):
        _, f, _, n, pt = hitung(data, a)
        print(f"{a:<11g} {rasio(*pt['port_scan']):<12.3f} "
              f"{rasio(*pt['brute_force']):<13.3f} {rasio(f, f + n):.3f}")

    print("\n=== EPISODE SERANGAN TERDETEKSI ===")
    print("jenis         AI     aturan SSH   gabungan")
    for k in per_tipe:
        a, s, g = (per_episode(ds, k) for ds in (det, det_ssh, det_gab))
        s = f"{s[0]}/{s[1]}" if k == "brute_force" else "-"
        print(f"{k:13s} {a[0]}/{a[1]:<4} {s:12s} {g[0]}/{g[1]}")
    print(f"Alarm palsu aturan SSH dari klien : {fp_ssh}")

    print("\n=== WAKTU ===")
    print(f"MTTD rata-rata : AI {mttd:.1f} detik, gabungan {mttd_gab:.1f} detik")
    if mttr:
        print(f"MTTR rata-rata : {avg(mttr):.1f} detik ({len(mttr)}/{len(eps_r)} episode diblokir)")
    else:
        print("MTTR : belum terukur. Jalankan responder, lalu: MODE=respons bash jalankan_uji.sh")
    with open("metrik_hasil.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["metrik", "nilai"])
        for k, v in [("precision", prec), ("recall", rec), ("recall_rata_per_jenis", macro),
                     ("f1", f1), ("fpr", fpr),
                     ("recall_port_scan", r_scan), ("recall_brute_force", r_brute),
                     ("episode_brute_ai", per_episode(det, "brute_force")[0]),
                     ("episode_brute_aturan", per_episode(det_ssh, "brute_force")[0]),
                     ("episode_brute_gabungan", per_episode(det_gab, "brute_force")[0]),
                     ("episode_brute_total", per_episode(det, "brute_force")[1]),
                     ("alarm_palsu_aturan", fp_ssh),
                     ("mttd_ai_detik", mttd), ("mttd_gabungan_detik", mttd_gab), ("mttr_detik", avg(mttr)),
                     ("episode_respons", len(eps_r)), ("episode_diblokir", len(mttr)),
                     ("tp", tp), ("fp", fp), ("fn", fn), ("tn", tn)]:
            w.writerow([k, f"{v:.4f}" if isinstance(v, float) else v])
    print("\nTersimpan: metrik_hasil.csv")


if __name__ == "__main__":
    main()
