#!/usr/bin/env bash
# pki.sh DIR: a test authority and server certificates, one per server case.
set -euo pipefail
mkdir -p "$1"; cd "$1"; : > index.txt; echo 1000 > serial
cat > ca.cnf <<CNF
[ca]
default_ca=d
[d]
database=index.txt
serial=serial
new_certs_dir=.
default_md=sha256
policy=p
unique_subject=no
[p]
commonName=supplied
CNF
key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.key" 2>/dev/null; }
authority() { key "$1"; openssl req -x509 -new -key "$1.key" -subj "/CN=$2" -days 3 -out "$1.crt" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign; }
authority testca "spore test authority"
authority otherca "an authority nobody trusts"
# leaf NAME SAN AUTHORITY FROM TO
leaf() {
    key "$1"; openssl req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr"
    printf 'subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' "$2" > "$1.ext"
    openssl ca -batch -notext -config ca.cnf -cert "$3.crt" -keyfile "$3.key" -in "$1.csr" -extfile "$1.ext" \
        -startdate "$4" -enddate "$5" -out "$1.crt" 2>/dev/null
}
day() { date -u -d "$1" +%Y%m%d%H%M%SZ; }
now=$(day '-1 day'); later=$(day '+2 days')
leaf good file.example.test testca "$now" "$later"
leaf unknown file.example.test otherca "$now" "$later"
leaf wrongname wrong.example.test testca "$now" "$later"
leaf expired file.example.test testca "$(day '-30 days')" "$(day '-2 days')"
leaf notyet file.example.test testca "$(day '+2 days')" "$(day '+30 days')"
key selfsigned
openssl req -x509 -new -key selfsigned.key -subj /CN=file.example.test -days 3 -out selfsigned.crt -addext subjectAltName=DNS:file.example.test
