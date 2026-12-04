#!/bin/bash
# Provenance of the path-search and CRL fixtures of src/preauth/pkinit/path_tests.rs and
# crl_tests.rs (plan 2 todo 30, findings C30-U2-10 and C30-U2-11): generated with the OpenSSL
# CLI, independent of this crate. Run from this directory:  bash generate-paths.sh
# (re-running replaces every key and certificate; the tests read the files; the dates are fixed
# so that every file is valid on the tests' clock, 2026-11-21).
# rr-root-new     self-signed EC P-256 root CN=rr-root, valid 2026-2099
# rr-root-old     the same subject and key, valid 2000-2001 (an expired root before its renewal)
# rr-kdc          a KDC under that key (SAN krbtgt/TEST.RSKRB5@TEST.RSKRB5)
# rr-inter-new    CA CN=rr-inter under rr-root, valid 2026-2099; rr-inter-old: the same subject and
#                 key, valid 2000-2001; rr-kdc-inter is a KDC under that key
# rr-crl-full     a full CRL of the root, revoking nothing
# rr-crl-scoped   a CRL of the root with a critical issuingDistributionPoint onlyContainsCACerts
# rr-crl-onlyuser, rr-crl-onlyattr, rr-crl-indirect, rr-crl-reasons, rr-crl-dp: as rr-crl-scoped,
#                 with onlyContainsUserCerts, onlyContainsAttributeCerts, indirectCRL, onlySomeReasons
#                 and a distributionPoint name in the issuingDistributionPoint
# rr-crl-delta    a CRL of the root with a critical deltaCRLIndicator
# rr-crl-unknown  a CRL of the root with an unknown critical extension
# rr-crl-noncrit  a CRL of the root with an unknown extension that is not critical
# rr-crl-alias    a full CRL signed by the root key under another issuer name (CN=rr-alias)
# rr-nosign-root  a self-signed root whose key usage lacks cRLSign; rr-nosign-kdc is a KDC under it
# rr-nosign-crl   a full CRL signed by that root
set -euo pipefail
export LC_ALL=C
umask 077
FROM=20260101000000Z
TO=20990101000000Z

cat >ext.cnf <<'EXT'
[kdc]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment, keyAgreement
extendedKeyUsage = 1.3.6.1.5.2.3.5
subjectKeyIdentifier = hash
subjectAltName = otherName:1.3.6.1.5.2.2;SEQUENCE:kdc_name
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
[nosign]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign
[kdc_name]
realm = EXP:0,GeneralString:TEST.RSKRB5
principal_name = EXP:1,SEQUENCE:kdc_seq
[kdc_seq]
name_type = EXP:0,INTEGER:2
name_string = EXP:1,SEQUENCE:kdc_parts
[kdc_parts]
p1 = GeneralString:krbtgt
p2 = GeneralString:TEST.RSKRB5
[crl_scoped]
issuingDistributionPoint = critical, @idp
[idp]
onlyCA = TRUE
[crl_onlyuser]
issuingDistributionPoint = critical, @idp_user
[idp_user]
onlyuser = TRUE
[crl_onlyattr]
# onlyContainsAttributeCerts [5] has no keyword in OpenSSL: the DER of SEQUENCE { [5] TRUE }
2.5.29.28 = critical, DER:30038501FF
[crl_indirect]
issuingDistributionPoint = critical, @idp_indirect
[idp_indirect]
indirectCRL = TRUE
[crl_reasons]
issuingDistributionPoint = critical, @idp_reasons
[idp_reasons]
onlysomereasons = keyCompromise
[crl_dp]
issuingDistributionPoint = critical, @idp_dp
[idp_dp]
fullname = URI:http://crl.example.test/root.crl
[crl_delta]
2.5.29.27 = critical, ASN1:INTEGER:1
[crl_unknown]
1.3.6.1.4.1.99999.1 = critical, ASN1:NULL
[crl_noncrit]
1.3.6.1.4.1.99999.2 = ASN1:NULL
EXT

ec() { openssl ecparam -name prime256v1 -genkey -noout -out "$1"; }
# root NAME KEY CN SECTION FROM TO: a self-signed root
root() {
  openssl req -new -key "$2" -subj "/O=RSKRB5 Test/CN=$3" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -signkey "$2" -sha256 -extfile ext.cnf -extensions "$4" \
    -not_before "$5" -not_after "$6" -out "$1.pem" 2>/dev/null
  rm -f "$1.csr"
}
# kdc NAME ISSUER_PEM ISSUER_KEY
kdc() {
  ec "$1.key"
  openssl req -new -key "$1.key" -subj "/O=RSKRB5 Test/CN=$1" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA "$2" -CAkey "$3" -CAcreateserial -CAserial serial.srl -sha256 \
    -extfile ext.cnf -extensions kdc -not_before "$FROM" -not_after "$TO" -out "$1.pem" 2>/dev/null
  rm -f "$1.csr" "$1.key"
}
# issue_ca NAME FROM TO: the intermediate CA CN=rr-inter under rr-root
issue_ca() {
  openssl req -new -key rr-inter.key -subj "/O=RSKRB5 Test/CN=rr-inter" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA rr-root-new.pem -CAkey rr-root.key -CAcreateserial -CAserial serial.srl \
    -sha256 -extfile ext.cnf -extensions ca -not_before "$2" -not_after "$3" -out "$1.pem" 2>/dev/null
  rm -f "$1.csr"
}
# crl OUT CERT KEY [SECTION]: a CRL with the extensions of SECTION
crl() {
  rm -rf crl.d && mkdir crl.d && : >crl.d/index.txt && echo 1000 >crl.d/crlnumber
  { printf '[ca]\ndefault_ca = c\n[c]\ndatabase = crl.d/index.txt\ncrlnumber = crl.d/crlnumber\ndefault_md = sha256\n'
    printf 'default_crl_days = 36500\n'
    if [ -n "${4:-}" ]; then printf 'crl_extensions = %s\n' "$4"; fi
    sed -n '/^\[crl_scoped\]/,$p' ext.cnf; } >crl.cnf
  openssl ca -config crl.cnf -keyfile "$3" -cert "$2" -gencrl -crl_lastupdate "$FROM" \
    -crl_nextupdate "$TO" -out "$1" -batch 2>/dev/null
  rm -rf crl.d crl.cnf
}

ec rr-root.key
root rr-root-new rr-root.key rr-root ca "$FROM" "$TO"
root rr-root-old rr-root.key rr-root ca 20000101000000Z 20010101000000Z
kdc rr-kdc rr-root-new.pem rr-root.key
crl rr-crl-full.pem rr-root-new.pem rr-root.key
crl rr-crl-scoped.pem rr-root-new.pem rr-root.key crl_scoped
for kind in onlyuser onlyattr indirect reasons dp; do
  crl "rr-crl-$kind.pem" rr-root-new.pem rr-root.key "crl_$kind"
done
crl rr-crl-delta.pem rr-root-new.pem rr-root.key crl_delta
crl rr-crl-unknown.pem rr-root-new.pem rr-root.key crl_unknown
crl rr-crl-noncrit.pem rr-root-new.pem rr-root.key crl_noncrit
root rr-alias-root rr-root.key rr-alias ca "$FROM" "$TO"
crl rr-crl-alias.pem rr-alias-root.pem rr-root.key
rm -f rr-alias-root.pem

ec rr-inter.key
issue_ca rr-inter-new 20260101000000Z 20990101000000Z
issue_ca rr-inter-old 20000101000000Z 20010101000000Z
kdc rr-kdc-inter rr-inter-new.pem rr-inter.key

ec rr-nosign.key
root rr-nosign-root rr-nosign.key rr-nosign nosign "$FROM" "$TO"
kdc rr-nosign-kdc rr-nosign-root.pem rr-nosign.key
crl rr-nosign-crl.pem rr-nosign-root.pem rr-nosign.key
rm -f rr-root.key rr-inter.key rr-nosign.key serial.srl ext.cnf
