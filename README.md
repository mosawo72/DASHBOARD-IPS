# IPS LightGBM Monitoring Dashboard

Dashboard monitoring read-only berbasis Python HTTP Server + SQLite untuk menampilkan hasil deteksi IPS LightGBM (4 kelas: Benign, DoS/DDoS, Brute Force-Web, SQL Injection).

## Menjalankan

`ash
python -m dashboard --database path/to/ips-monitoring.sqlite3 --host 127.0.0.1 --port 8050
`

Atau:

`ash
python dashboard/app.py --database path/to/ips-monitoring.sqlite3 --port 8050
`
