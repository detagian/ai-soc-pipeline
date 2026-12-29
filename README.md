# AI-SOC: Pipeline Deteksi & Respons Serangan Jaringan Lima Lapisan

Implementasi dan pengujian sebuah *Security Operations Center* (SOC) otomatis
berbasis AI yang berjalan di lingkungan lab terisolasi. Sistem memadukan
deteksi anomali (KitNET), korelasi SIEM (Wazuh) dengan pemetaan MITRE ATT&CK,
dan respons otomatis bertingkat (SOAR) dengan *explainable AI* serta
anonimisasi data sesuai UU PDP No. 27/2022.

- **Penulis:** M. Deta Gian Faiz (NIM 25.55.1757)
- **Program:** S2 PJJ Informatika, Universitas AMIKOM Yogyakarta
- **Video demonstrasi:** https://www.youtube.com/watch?v=KJ_8hd68TvE (unlisted)
- **Laporan (paper):** lihat `docs/` atau tautan yang dilampirkan pada submission.

> Proyek ini hanya untuk edukasi dan **hanya boleh dijalankan di lingkungan lab
> yang terisolasi**. Lab memang memuat akun dan sandi lemah secara sengaja.

---

## Arsitektur Lima Lapisan

```
Lapisan 1  Pengumpulan Data   Zeek  ->  conn.log, ssh.log (JSON)
   |
Lapisan 2  Ingestion & Fitur  Python stream (tail + ekstraksi fitur)
   |
Lapisan 3  AI Inference       KitNET (ensemble autoencoder) -> skor anomali
                              + aturan login gagal SSH + XAI (alasan)
   |
Lapisan 4  SIEM & Korelasi    Wazuh -> aturan + pemetaan MITRE ATT&CK
                              (T1046 port scan, T1110 brute force)
   |
Lapisan 5  SOAR / Respons     responder.py -> graduated response:
                              log / escalate HITL / block iptables + rollback
```

## Struktur Repositori

```
ai-soc-pipeline/
├── AutoZeekWatch/            # Lapisan 2,3,5: pipeline AI + jembatan Wazuh + responder
│   ├── AutoZeekWatch/        #   kode KitNET (train.py, infer.py, utils.py) — upstream NYU
│   ├── ai_to_wazuh.py        #   Lapisan 3->4: skor AI -> alert JSON + XAI + anonimisasi HMAC
│   ├── responder.py          #   Lapisan 5: SOAR graduated response (HITL/blokir/rollback)
│   ├── analisa_metrik.py     #   hitung Precision/Recall/F1/FPR/MTTD/MTTR
│   ├── mttr.py               #   MTTD/MTTR serangan terakhir (uji respons)
│   ├── jalankan_uji.sh       #   skenario uji (baseline, serangan, evasion)
│   ├── conn_kit.joblib       #   model KitNET terlatih
│   ├── requirements.txt
│   └── alerts/               #   keluaran alert (di-mount read-only ke Wazuh)
├── lab-ai-soc/               # Lapisan 1: lab Docker (Zeek, victim, attacker, client)
│   ├── docker-compose.yml
│   ├── victim/ , attacker/   #   Dockerfile korban & penyerang
│   └── cek.sh                #   uji cepat Lapisan 1
├── wazuh/                    # Lapisan 4: aturan khusus + panduan integrasi
│   ├── local_rules.xml
│   └── README.md
└── docs/                     # (opsional) laporan, panduan video
```

## Prasyarat

- Docker & Docker Compose
- Python 3.10+ (untuk `responder.py` dan `analisa_metrik.py` di host)
- RAM ± 4 GB (Wazuh indexer cukup berat)

---

## Cara Menjalankan

### 1. Lab jaringan (Lapisan 1)

```bash
cd lab-ai-soc
docker compose up -d
bash cek.sh                 # harus: "BERHASIL: Lapisan 1 berjalan."
```

### 2. Wazuh (Lapisan 4)

Lihat `wazuh/README.md` untuk menjalankan stack Wazuh resmi dan memasang
`local_rules.xml`.

### 3. Pipeline AI (Lapisan 2 & 3)

```bash
cd AutoZeekWatch
pip install -r requirements.txt

# inferensi: beri skor anomali dari stream conn.log Zeek
python AutoZeekWatch/infer.py --log-dir /path/ke/logs --modules CONN &

# jembatan: skor AI -> alert JSON untuk Wazuh (+ XAI + anonimisasi)
python ai_to_wazuh.py
```

> Melatih ulang model (opsional):
> `python AutoZeekWatch/train.py --log-dir /path/ke/logs/normal --modules CONN`

### 4. Respons otomatis (Lapisan 5)

```bash
cd AutoZeekWatch
python3 responder.py          # TIMEOUT=60 python3 responder.py untuk demo
```

---

## Pengujian & Metrik

```bash
cd AutoZeekWatch

# Uji DETEKSI (responder dimatikan): Precision/Recall/F1/FPR + MTTD
bash jalankan_uji.sh
python3 analisa_metrik.py

# Uji RESPONS (responder dijalankan di tab lain): MTTR
MODE=respons bash jalankan_uji.sh
python3 analisa_metrik.py
```

Variabel berguna: `RONDE` (jumlah ronde), `EVASION=1` (ronde scan/brute lambat),
`BRUTE_PANJANG=1` (brute force realistis), `AMBANG` (ambang deteksi, default 1000).

### Ringkasan hasil pengujian

| Metrik | Nilai |
|--------|-------|
| Precision | 1,000 |
| F1-Score | 0,993 |
| False Positive Rate | 0,000 |
| Port scan terdeteksi (gabungan) | 9/9 episode |
| Brute force terdeteksi (gabungan) | 9/9 episode |
| MTTD (gabungan) | 8,3 detik |
| MTTR | 7,3 detik (7/8 episode diblokir) |

Catatan: model AI kuat untuk *port scan* namun lemah untuk *brute force*
(recall per koneksi 0,209); aturan login gagal SSH menutup celah ini sehingga
deteksi per episode mencapai 9/9.

---

## Keamanan & Privasi

- IP sumber disamarkan dengan HMAC-SHA256 sebelum masuk ke SIEM.
- Peta alias→IP asli dan kunci HMAC disimpan di `private/` dan **tidak pernah
  di-commit** (lihat `.gitignore`). Wazuh hanya diberi akses ke folder `alerts/`.
- Jalankan hanya di lab terisolasi.

## Atribusi & Lisensi

Lapisan AI inti memakai **AutoZeekWatch** / KitNET (NYU HSRN, lisensi MIT —
lihat `AutoZeekWatch/LICENSE` dan `AutoZeekWatch/README.upstream.md`). Berkas
`ai_to_wazuh.py`, `responder.py`, `analisa_metrik.py`, `mttr.py`,
`jalankan_uji.sh`, `wazuh/local_rules.xml`, dan konfigurasi lab merupakan
tambahan karya penulis untuk proyek ini.
