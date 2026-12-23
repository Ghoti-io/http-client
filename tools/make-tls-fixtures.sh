#!/bin/sh
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io HTTP Client.
#
# Ghoti.io HTTP Client is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
#
# Make the certificates, keys (PKCS#8) and the revocation list of tests/data/tls/, all in
# DER, with OpenSSL 3.4 or later. Except where it says so, each certificate is of the root,
# valid 2020-01-01 to 2049-12-31, for a server (serverAuth) with the names server.test,
# *.server.test, localhost, 127.0.0.1 and ::1. The tests read no octet of them as a
# constant, so the files can be made again at any time.
#
#   root      the authority the tests trust; root.crl is its list, with `revoked` on it
#   server    as above
#   other     only for other.test
#   expired   valid until 2020-12-31
#   future    valid from 2049-01-01
#   client    for a client (clientAuth), and with no names
#   misused   for a client, though it has the names
#   stranger  of another authority
#   listed    says that the list is at http://crl.test:8080/root.crl
#   revoked   says so too, and is on it
#
# Usage (from the library root): tools/make-tls-fixtures.sh

set -eu
out=tests/data/tls
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
from=20200101000000Z
to=20491231235959Z
names='DNS:server.test,DNS:*.server.test,DNS:localhost,IP:127.0.0.1,IP:::1'
list='crlDistributionPoints=URI:http://crl.test:8080/root.crl'

ec_key() { openssl ecparam -name prime256v1 -genkey -noout -out "$work/$1.key"; }

authority() { # name
  ec_key "$1"
  openssl req -x509 -new -key "$work/$1.key" -sha256 -subj "/CN=http-client test $1" \
    -set_serial 1 -not_before $from -not_after $to \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' -out "$work/$1.pem"
}

leaf() { # name serial authority from to purpose names [extension]
  ec_key "$1"
  openssl req -new -key "$work/$1.key" -subj "/CN=http-client test $1" \
    -out "$work/$1.csr"
  {
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
    printf 'extendedKeyUsage=%s\n' "$6"
    if [ -n "$7" ]; then printf 'subjectAltName=%s\n' "$7"; fi
    printf '%s\n' "${8:-}"
  } > "$work/$1.cnf"
  openssl x509 -req -in "$work/$1.csr" -CA "$work/$3.pem" -CAkey "$work/$3.key" \
    -sha256 -set_serial "$2" -not_before "$4" -not_after "$5" \
    -extfile "$work/$1.cnf" -out "$work/$1.pem" 2>/dev/null
  openssl x509 -in "$work/$1.pem" -outform der -out "$out/$1.der"
  openssl pkcs8 -topk8 -nocrypt -in "$work/$1.key" -outform der -out "$out/$1.pkcs8"
}

authority root
authority elsewhere
openssl x509 -in "$work/root.pem" -outform der -out "$out/root.der"
leaf server 16 root $from $to serverAuth "$names"
leaf other 17 root $from $to serverAuth 'DNS:other.test'
leaf expired 18 root $from 20201231235959Z serverAuth "$names"
leaf future 19 root 20490101000000Z $to serverAuth "$names"
leaf client 20 root $from $to clientAuth ''
leaf misused 21 root $from $to clientAuth "$names"
leaf stranger 22 elsewhere $from $to serverAuth "$names"
leaf listed 23 root $from $to serverAuth "$names" "$list"
leaf revoked 24 root $from $to serverAuth "$names" "$list"

cat > "$work/ca.cnf" <<CNF
[ca]
default_ca = list
[list]
database = $work/index
crlnumber = $work/number
default_md = sha256
crl_extensions = ext
[ext]
authorityKeyIdentifier = keyid
CNF
: > "$work/index"
echo 01 > "$work/number"
openssl ca -config "$work/ca.cnf" -cert "$work/root.pem" -keyfile "$work/root.key" \
  -revoke "$work/revoked.pem" 2>/dev/null
openssl ca -config "$work/ca.cnf" -cert "$work/root.pem" -keyfile "$work/root.key" \
  -gencrl -crl_lastupdate $from -crl_nextupdate $to -out "$work/root.crl.pem" 2>/dev/null
openssl crl -in "$work/root.crl.pem" -outform der -out "$out/root.crl"
chmod 644 "$out"/*
