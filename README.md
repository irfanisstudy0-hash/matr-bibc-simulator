# Backup Online — Simulator Tesis MATR-BIBC (Rev 1)

Folder ini **siap langsung di-upload ke GitHub** dan di-deploy gratis ke **Streamlit Community Cloud** sebagai cadangan jika laptop utama bermasalah saat sidang. Seluruh *path* file sudah diubah ke *path relatif* (aman di server Linux Cloud) dan **tidak menyentuh** file simulator asli di laptop.

## Isi Folder
- `app_p1_rev1.py` — Simulator Benchmark Sintetis (60 Skenario P1, 18 tab)
- `app_cve_rev1.py` — Simulator Validasi Eksternal 100 CVE Resmi (`20260819T074327Z`, 15 tab)
- `REAL_100_CVE_OFFICIAL_20260819T074327Z.csv` — Dataset resmi 100 CVE
- `b2_local_risk_inputs.csv` — Dataset input lokal Baseline B2 terkunci
- `epss_scores_100_subset.csv` — Subset 100 baris skor & persentil EPSS resmi FIRST.org
- `requirements.txt` — Daftar library Python (`streamlit`, `pandas`, `plotly`, `scipy`)

## Cara Deploy ke Streamlit Community Cloud (Gratis, ~5 Menit)
1. **Upload ke GitHub:**
   - Buka https://github.com → login → klik **New repository** (misal: `matr-bibc-simulator`).
   - Pilih **Public** (bisa deploy 2 app sekaligus gratis) atau **Private** (1 app gratis).
   - Klik **uploading an existing file** → *drag & drop* **semua isi folder ini** → klik **Commit changes**.
2. **Deploy Simulator P1 (Sintetis 60 Skenario):**
   - Buka https://share.streamlit.io → login dengan akun GitHub.
   - Klik **Create app** → pilih repository `matr-bibc-simulator` → **Main file path:** `app_p1_rev1.py` → klik **Deploy**.
3. **Deploy Simulator 100 CVE (dari repo yang sama):**
   - Klik **Create app** lagi → pilih repository `matr-bibc-simulator` → **Main file path:** `app_cve_rev1.py` → klik **Deploy**.

> **Tips Sidang:** Buka kedua link 10 menit sebelum sidang dimulai agar aplikasi tidak dalam kondisi *sleep*. Tetap simpan `Presentasi_MATR_BIBC_Rev_16.pdf` di flashdisk & Google Drive sebagai cadangan presentasi.
