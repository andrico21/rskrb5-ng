#!/bin/bash
# Provenance of the chain-validation fixtures of tests/pkinit/chain.rs (plan 2
# todo 29, mutation triage lane B): generated with the OpenSSL CLI under the
# root ca-chain, which the tests trust (re-running replaces every key and
# certificate; the tests read the files). Run from this directory:  bash generate.sh
# ca-chain        EC P-256 root CA; kdc-root is a KDC under it (every KDC has a subject key identifier)
# inter           CA:TRUE pathlen:0 under ca-chain; kdc-inter is a KDC under it
# inter-impostor  subject CN=inter, CA, another key (signs nothing of kdc-inter)
# noca            CA:FALSE intermediate; kdc-noca under it
# nosign          CA:TRUE without keyCertSign; kdc-nosign under it
# top, mid        top CA pathlen:0 under ca-chain, mid CA under top; kdc-deep under mid
# ca-impostor     self-signed with ca-chain's subject and another key; kdc-forged under it;
#                 crl-forged.pem: its CRL (issuer name ca-chain) revoking kdc-root
# ca-alias        self-signed CN=ca-alias with ca-chain's key; kdc-misnamed under it
# kdc-future      KDC under ca-chain, valid 2099-2100
# kdc-badcomp     KDC under ca-chain whose SAN is krbtgt/OTHER.RSKRB5@TEST.RSKRB5
# crl-root.pem    ca-chain CRL revoking kdc-root
# crl-stale.pem   ca-chain CRL valid 2020-2021 (stale), revoking nothing
# budget.pem      16 CAs CN=dup1 (one key) under CN=dup2, 16 CAs CN=dup2 (one key)
#                 under the never-trusted CN=dead, then one CN=dup1 under ca-chain;
#                 kdc-dup is a KDC under CN=dup1
# ca-rsa2048      RSA-2048 root; kdc-rsa2048 is a KDC under it (the 2048-bit floor)
# ca-p384         P-384 root; kdc-p384 is a KDC under it (SHA-384)
# kdc-p521        self-signed KDC certificate with a P-521 key (an unsupported curve)
set -euo pipefail
export LC_ALL=C
DAYS=36500
umask 077

cat >ext.cnf <<'EXT'
[kdc]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment, keyAgreement
extendedKeyUsage = 1.3.6.1.5.2.3.5
subjectKeyIdentifier = hash
subjectAltName = otherName:1.3.6.1.5.2.2;SEQUENCE:kdc_name
[kdc_badcomp]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment, keyAgreement
extendedKeyUsage = 1.3.6.1.5.2.3.5
subjectAltName = otherName:1.3.6.1.5.2.2;SEQUENCE:badcomp_name
[ca0]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
[noca]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyCertSign
[nosign]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature
[kdc_name]
realm = EXP:0,GeneralString:TEST.RSKRB5
principal_name = EXP:1,SEQUENCE:kdc_seq
[kdc_seq]
name_type = EXP:0,INTEGER:2
name_string = EXP:1,SEQUENCE:kdc_parts
[kdc_parts]
p1 = GeneralString:krbtgt
p2 = GeneralString:TEST.RSKRB5
[badcomp_name]
realm = EXP:0,GeneralString:TEST.RSKRB5
principal_name = EXP:1,SEQUENCE:badcomp_seq
[badcomp_seq]
name_type = EXP:0,INTEGER:2
name_string = EXP:1,SEQUENCE:badcomp_parts
[badcomp_parts]
p1 = GeneralString:krbtgt
p2 = GeneralString:OTHER.RSKRB5
EXT

ec() { openssl ecparam -name prime256v1 -genkey -noout -out "$1"; }
# self NAME KEY CN SECTION: a self-signed certificate
self() {
  openssl req -new -x509 -key "$2" -sha256 -days "$DAYS" -subj "/O=RSKRB5 Test/CN=$3" \
    -config ext.cnf -extensions "$4" -out "$1.pem" 2>/dev/null || \
  openssl req -new -x509 -key "$2" -sha256 -days "$DAYS" -subj "/O=RSKRB5 Test/CN=$3" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$1.pem"
}
# issue OUT KEY CN ISSUER_PEM ISSUER_KEY SECTION [x509 args...]
issue() {
  local out=$1 key=$2 cn=$3 ca=$4 cakey=$5 section=$6
  shift 6
  openssl req -new -key "$key" -subj "/O=RSKRB5 Test/CN=$cn" -out "$out.csr"
  openssl x509 -req -in "$out.csr" -CA "$ca" -CAkey "$cakey" -CAcreateserial -CAserial serial.srl \
    -sha256 -extfile ext.cnf -extensions "$section" -out "$out.pem" "$@"
  rm -f "$out.csr"
}
ROOT=ca-chain.pem
ROOTKEY=ca-chain.key
ec ca-chain.key
self ca-chain ca-chain.key ca-chain ca
ec kdc-root.key
issue kdc-root kdc-root.key kdc-root $ROOT $ROOTKEY kdc -days "$DAYS"

for k in inter inter-impostor noca nosign top mid ca-impostor kdc-inter kdc-noca kdc-nosign \
  kdc-deep kdc-forged kdc-misnamed kdc-future kdc-badcomp dup1 dup2 dead kdc-dup; do
  ec "$k.key"
done
issue inter inter.key inter $ROOT $ROOTKEY ca0 -days "$DAYS"
issue kdc-inter kdc-inter.key kdc-inter inter.pem inter.key kdc -days "$DAYS"
issue inter-impostor inter-impostor.key inter $ROOT $ROOTKEY ca -days "$DAYS"
issue noca noca.key noca $ROOT $ROOTKEY noca -days "$DAYS"
issue kdc-noca kdc-noca.key kdc-noca noca.pem noca.key kdc -days "$DAYS"
issue nosign nosign.key nosign $ROOT $ROOTKEY nosign -days "$DAYS"
issue kdc-nosign kdc-nosign.key kdc-nosign nosign.pem nosign.key kdc -days "$DAYS"
issue top top.key top $ROOT $ROOTKEY ca0 -days "$DAYS"
issue mid mid.key mid top.pem top.key ca -days "$DAYS"
issue kdc-deep kdc-deep.key kdc-deep mid.pem mid.key kdc -days "$DAYS"
self ca-impostor ca-impostor.key ca-chain ca
issue kdc-forged kdc-forged.key kdc-forged ca-impostor.pem ca-impostor.key kdc -days "$DAYS"
self ca-alias $ROOTKEY ca-alias ca
issue kdc-misnamed kdc-misnamed.key kdc-misnamed ca-alias.pem $ROOTKEY kdc -days "$DAYS"
issue kdc-future kdc-future.key kdc-future $ROOT $ROOTKEY kdc -not_before 20990101000000Z -not_after 21000101000000Z
issue kdc-badcomp kdc-badcomp.key kdc-badcomp $ROOT $ROOTKEY kdc_badcomp -days "$DAYS"

# CRLs.
crl() {  # crl OUT CERT KEY [ca args...]
  local out=$1 cert=$2 key=$3
  shift 3
  rm -rf crl.d && mkdir crl.d && : >crl.d/index.txt && echo 1000 >crl.d/crlnumber
  printf '[ca]\ndefault_ca = c\n[c]\ndatabase = crl.d/index.txt\ncrlnumber = crl.d/crlnumber\ndefault_md = sha256\ndefault_crl_days = 36500\n' >crl.cnf
  "$@"
  openssl ca -config crl.cnf -keyfile "$key" -cert "$cert" -gencrl -out "$out" -batch ${CRL_ARGS:-} 2>/dev/null
  rm -rf crl.d crl.cnf
}
crl crl-forged.pem ca-impostor.pem ca-impostor.key \
  openssl ca -config crl.cnf -keyfile ca-impostor.key -cert ca-impostor.pem -revoke kdc-root.pem -batch
crl crl-root.pem $ROOT $ROOTKEY \
  openssl ca -config crl.cnf -keyfile $ROOTKEY -cert $ROOT -revoke kdc-root.pem -batch
CRL_ARGS="-crl_lastupdate 20200101000000Z -crl_nextupdate 20210101000000Z" crl crl-stale.pem $ROOT $ROOTKEY true

# Other key types.
openssl genrsa -out ca-rsa2048.key 2048 2>/dev/null
self ca-rsa2048 ca-rsa2048.key ca-rsa2048 ca
ec kdc-rsa2048.key
issue kdc-rsa2048 kdc-rsa2048.key kdc-rsa2048 ca-rsa2048.pem ca-rsa2048.key kdc -days "$DAYS"
openssl ecparam -name secp384r1 -genkey -noout -out ca-p384.key
self ca-p384 ca-p384.key ca-p384 ca
ec kdc-p384.key
openssl req -new -key kdc-p384.key -subj "/O=RSKRB5 Test/CN=kdc-p384" -out kdc-p384.csr
openssl x509 -req -in kdc-p384.csr -CA ca-p384.pem -CAkey ca-p384.key -CAcreateserial -CAserial serial.srl \
  -sha384 -extfile ext.cnf -extensions kdc -days "$DAYS" -out kdc-p384.pem
rm -f kdc-p384.csr
openssl ecparam -name secp521r1 -genkey -noout -out kdc-p521.key
openssl req -new -x509 -key kdc-p521.key -sha256 -days "$DAYS" -subj "/O=RSKRB5 Test/CN=kdc-p521" \
  -addext "subjectAltName=DNS:kdc.test.rskrb5" -out kdc-p521.pem

# The signature budget.
self dup2-signer dup2.key dup2 ca
self dead-signer dead.key dead ca
issue dup1-signer dup1.key dup1 $ROOT $ROOTKEY ca -days "$DAYS"
: >budget.pem
for n in $(seq -w 1 16); do
  issue "l1-$n" dup1.key dup1 dup2-signer.pem dup2.key ca -days "$DAYS"
  cat "l1-$n.pem" >>budget.pem
done
for n in $(seq -w 1 16); do
  issue "l2-$n" dup2.key dup2 dead-signer.pem dead.key ca -days "$DAYS"
  cat "l2-$n.pem" >>budget.pem
done
cat dup1-signer.pem >>budget.pem
issue kdc-dup kdc-dup.key kdc-dup dup1-signer.pem dup1.key kdc -days "$DAYS"
rm -f l1-*.pem l2-*.pem dup2-signer.pem dead-signer.pem dup1-signer.pem serial.srl ext.cnf \
  inter-impostor.key noca.key nosign.key top.key mid.key ca-impostor.key dup1.key dup2.key dead.key inter.key \
  ca-chain.key ca-rsa2048.key ca-p384.key kdc-p521.key
