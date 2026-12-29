"""MTTD & MTTR serangan terakhir pada uji respons (MODE=respons)."""
from analisa_metrik import (baca_alert_ssh, baca_blok, baca_episode, baca_koneksi,
                            deteksi_aturan, deteksi_pertama, gabung, hitung_mttr)

eps = baca_episode("episodes_respons.csv")[-1:]
if not eps:
    raise SystemExit("episodes_respons.csv belum ada. Jalankan: MODE=respons bash jalankan_uji.sh")
det = gabung(deteksi_pertama(baca_koneksi("anomalies.log"), eps),
             deteksi_aturan(baca_alert_ssh(), eps))
mttr = hitung_mttr(det, baca_blok("responder.log"))
print("Jenis serangan        :", eps[0][0])
print("MTTD serangan terakhir:", f"{max(0, det[0] - eps[0][1]):.1f} detik" if det[0] is not None else "tak terdeteksi")
print("MTTR serangan terakhir:", f"{mttr[0]:.1f} detik" if mttr else "tak ada blok")
