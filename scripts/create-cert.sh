#!/usr/bin/env bash
set -euo pipefail
umask 077
destination=${1:-tls}
mkdir -m 700 -- "$destination"
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 30 \
    -subj '/CN=CryptoStorage local CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$destination/ca.key" -out "$destination/ca.crt"
openssl req -new -newkey rsa:3072 -sha256 -nodes -subj '/CN=localhost' \
    -keyout "$destination/server.key" -out "$destination/server.csr"
cat > "$destination/server.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1
EXT
openssl x509 -req -days 30 -sha256 -in "$destination/server.csr" \
    -CA "$destination/ca.crt" -CAkey "$destination/ca.key" -CAcreateserial \
    -extfile "$destination/server.ext" -out "$destination/server.crt"
rm -- "$destination/server.csr" "$destination/server.ext" "$destination/ca.srl"
