# MATAN PUTRA — Gmail OTP sender

## Setup sekali
1. Buka https://script.google.com/ dengan akun Gmail pengirim.
2. Buat project baru, lalu salin isi `Code.gs` dari folder ini.
3. Buka **Project Settings → Script Properties → Add script property**:
   - Property: `MAILER_SECRET`
   - Value: buat secret acak panjang (minimal 32 karakter). Simpan sendiri; jangan kirim lewat chat atau commit ke GitHub.
4. Jalankan fungsi `doPost` tidak perlu manual. Pilih **Deploy → New deployment → Web app**.
5. Set **Execute as: Me** dan **Who has access: Anyone**, lalu Deploy dan setujui izin kirim email.
6. Simpan URL Web App yang berakhiran `/exec`. URL dan secret akan dipasang sebagai Worker secrets `MAILER_URL` dan `MAILER_SECRET` pada tahap integrasi backend.

## Batasan
Apps Script dan Gmail memiliki kuota pengiriman serta kebijakan Google yang dapat berubah. Ini bukan jaminan pengiriman tanpa batas atau gratis selamanya. Kode OTP dibuat, disimpan dalam bentuk hash, dibatasi masa berlakunya, dan diverifikasi oleh backend MATAN PUTRA — jangan membuat atau memverifikasi OTP di browser.
