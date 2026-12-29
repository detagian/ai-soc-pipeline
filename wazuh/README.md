# Integrasi Wazuh (Lapisan 4 — SIEM & Korelasi)

Folder ini hanya memuat berkas aturan khusus proyek (`local_rules.xml`).
Stack Wazuh sendiri (manager, indexer, dashboard) dijalankan dari repositori
resmi Wazuh agar sertifikat dan kata sandi digenerasi di mesin Anda sendiri —
**jangan** menaruh sertifikat atau kata sandi di repositori ini.

## 1. Jalankan stack Wazuh resmi

```bash
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.12
cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

## 2. Beri Wazuh akses ke folder alert AI (read-only)

Tambahkan baris volume berikut pada service `wazuh.manager` di
`single-node/docker-compose.yml`:

```yaml
    volumes:
      # ... volume bawaan lainnya ...
      - ${HOME}/AutoZeekWatch/alerts:/var/log/ai-soc:ro
```

Catatan privasi: yang di-mount hanya folder `alerts/` (berisi peringatan dengan
IP yang sudah disamarkan), **bukan** seluruh folder `AutoZeekWatch` — agar peta
IP asli (`private/ip_map.json`) tidak pernah terlihat oleh Wazuh.

Lalu tambahkan blok `localfile` berikut agar Wazuh membaca alert AI
(sudah termasuk pada konfigurasi manajer proyek):

```xml
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/ai-soc/ai_alerts.json</location>
  </localfile>
</ossec_config>
```

## 3. Pasang aturan AI-SOC

```bash
cd wazuh-docker/single-node
docker compose cp ../../ai-soc-pipeline/wazuh/local_rules.xml \
  wazuh.manager:/var/ossec/etc/rules/local_rules.xml
docker compose exec wazuh.manager \
  chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml
docker compose restart wazuh.manager
```

## 4. Uji aturan

```bash
echo '{"integration":"ai_soc","src_masked":"host-tes","attack_type":"brute_force","severity":"high"}' \
  | docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-logtest
```

Hasil yang benar memuat `id: '100121'` dan `level: '12'`.

## Pemetaan aturan ke MITRE ATT&CK

| Rule ID | Deskripsi | Severity | MITRE |
|---------|-----------|----------|-------|
| 100110  | Dugaan port scan (perlu ditinjau) | level 7 | T1046 |
| 100111  | Port scan terkonfirmasi | level 12 | T1046 |
| 100120  | Dugaan brute force SSH (perlu ditinjau) | level 7 | T1110 |
| 100121  | Brute force SSH terkonfirmasi | level 12 | T1110 |
