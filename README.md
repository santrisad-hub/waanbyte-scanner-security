# waanbyte-scanner-security
WAANBYTE SECURITY SCANNER Version 1.0  

FORR FREEE TEST:)

cara menggunakan 

pkg update -y
pkg install python curl -y

Pastikan Nuclei sudah tersedia:
nuclei -version

lalu gitclone. jika sudah semua jalankan perintah:

x -h

dan jangan lupa gunakan perintah permanen yaitu:
cat > ~/bin/x <<'SH'
#!/data/data/com.termux/files/usr/bin/bash
exec python "$HOME/WaanByteScanner/scanner.py" "$@"
SH

chmod +x ~/bin/x

grep -qxF 'export PATH="$HOME/bin:$PATH"' ~/.bashrc 2>/dev/null || \
echo 'export PATH="$HOME/bin:$PATH"' >> ~/.bashrc

source ~/.bashrc

untuk test pertama:) 

selamat mencoba
