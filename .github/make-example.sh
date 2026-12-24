#!/usr/bin/env bash
# Makes a small repository whose latest change drops TLS 1.2 and so locks out old programs.
set -euo pipefail
mkdir "$1" && cd "$1"
git init -q -b main .
git config user.name example && git config user.email example@example.invalid
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -out site.pem -days 2 -subj /CN=shop.test 2>/dev/null
cat > curvefew.yml <<'YML'
configs:
  - path: nginx.conf
    server: nginx
YML
cat > nginx.conf <<'CONF'
events {}
http {
  server {
    listen 443 ssl;
    server_name shop.test;
    ssl_certificate site.pem;
    ssl_certificate_key /etc/ssl/site.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384;
  }
}
CONF
git add -A && git commit -qm "Today"
git checkout -qb change
sed -i.bak 's/TLSv1.2 TLSv1.3/TLSv1.3/' nginx.conf && rm nginx.conf.bak
git commit -qam "Drop TLS 1.2"
