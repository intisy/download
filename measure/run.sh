#!/bin/bash
# What libcurl keeps in this process's memory once an answer was released; prints counts only.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
sources="src/memory.c src/sha256.c src/text.c src/address.c src/url.c src/cancel.c src/request.c src/transfer.c src/fetch.c src/file.c src/store.c src/transport_curl.c src/file_system_posix.c test/http_fixture.c"
cc -O2 -DDOWNLOAD_TEST_HOOKS -std=c11 -D_GNU_SOURCE -Iinclude -Isrc -Itest measure/scan.c $sources -o "$work/scan" -ldl -lpthread
openssl req -x509 -newkey rsa:2048 -nodes -keyout measure/key.pem -out measure/cert.pem -days 1 -subj "/CN=made-for-a-test" \
    -addext "subjectAltName=IP:127.0.0.1,DNS:plain-target.invalid" 2>/dev/null
"$work/scan" > "$work/server" & server=$!
sleep 2; read -r plain proxy < "$work/server"
python3 measure/front.py "$plain" > "$work/front" 2> "$work/versions" & front=$!
trap 'kill $server $front 2>/dev/null || true' EXIT
sleep 2; read -r secure secure_proxy < "$work/front"
curl --version | head -1
ls -l /usr/lib/*/libcurl.so.4 /usr/lib/*/libcurl.so.4.*
echo "== http"; "$work/scan" "$plain" "$proxy"
echo "== http, a body into a file alone"; "$work/scan" "$plain" "$proxy" 10
echo "== https, before the certificate is trusted: expected refused"; SECURE=1 "$work/scan" "$secure" "$secure_proxy" 0
sudo cp measure/cert.pem /usr/local/share/ca-certificates/made-for-a-test.crt
sudo update-ca-certificates > /dev/null 2>&1
echo "== https"; SECURE=1 "$work/scan" "$secure" "$secure_proxy"
echo "== https, a body into a file alone"; SECURE=1 "$work/scan" "$secure" "$secure_proxy" 10
sort "$work/versions" | uniq -c
