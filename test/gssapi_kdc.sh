#!/bin/bash
# shellcheck shell=bash
#
# Start a throwaway MIT KDC, obtain a real service ticket, and drive the
# ejabberd SASL GSSAPI mechanism through the full RFC 4752 exchange.
#
# Requirements: kdb5_util, kadmin.local, krb5kdc, escript.
# The test profile must already be compiled (make gssapi-kdc does that).

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d)
PORT=${KRB5_TEST_PORT:-10088}
REALM=${KRB5_TEST_REALM:-EXAMPLE.COM}
USER=${KRB5_TEST_USER:-user}
PASS=${KRB5_TEST_PASS:-userpass}
SERVICE="xmpp/example.com"
KDC_PID=

export PATH="/usr/sbin:/usr/local/sbin:${PATH}"
export KRB5_CONFIG="${TMP}/krb5.conf"
export KRB5_KDC_PROFILE="${TMP}/kdc.conf"
export KRB5_KTNAME="${TMP}/xmpp.keytab"

cleanup() {
    if [ -n "${KDC_PID}" ]; then
        kill "${KDC_PID}" 2>/dev/null || true
        wait "${KDC_PID}" 2>/dev/null || true
    fi
    rm -rf "${TMP}"
}
trap cleanup EXIT

for tool in kdb5_util kadmin.local krb5kdc escript; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "missing required tool: ${tool}" >&2
        exit 77
    fi
done

cat >"${KRB5_CONFIG}" <<EOF
[libdefaults]
 default_realm = ${REALM}
 dns_lookup_kdc = false
 dns_lookup_realm = false
 rdns = false
 udp_preference_limit = 1

[realms]
 ${REALM} = {
  kdc = 127.0.0.1:${PORT}
  admin_server = 127.0.0.1:${PORT}
 }
EOF

cat >"${KRB5_KDC_PROFILE}" <<EOF
[kdcdefaults]
 kdc_ports = ${PORT}
 kdc_tcp_ports = ${PORT}

[realms]
 ${REALM} = {
  database_name = ${TMP}/principal
  admin_keytab = ${TMP}/kadm5.keytab
  acl_file = ${TMP}/kadm5.acl
  key_stash_file = ${TMP}/.k5.${REALM}
  max_life = 10h
  max_renewable_life = 7d
  supported_enctypes = aes256-cts-hmac-sha1-96:normal aes128-cts-hmac-sha1-96:normal aes256-cts-hmac-sha384-192:normal aes128-cts-hmac-sha256-128:normal
 }
EOF

printf '%s\n' "*/admin@${REALM} *" >"${TMP}/kadm5.acl"

kdb5_util create -s -P masterpass -r "${REALM}" >/dev/null
kadmin.local -q "addprinc -pw ${PASS} ${USER}@${REALM}" >/dev/null
kadmin.local -q "modprinc +requires_pre_auth ${USER}@${REALM}" >/dev/null
kadmin.local -q "addprinc -randkey ${SERVICE}@${REALM}" >/dev/null
kadmin.local -q "ktadd -k ${KRB5_KTNAME} ${SERVICE}@${REALM}" >/dev/null

krb5kdc -n >"${TMP}/kdc.log" 2>&1 &
KDC_PID=$!

ready=false
for _ in $(seq 1 50); do
    if ! kill -0 "${KDC_PID}" 2>/dev/null; then
        echo "krb5kdc exited during startup" >&2
        cat "${TMP}/kdc.log" >&2
        exit 1
    fi
    if (exec 3<>"/dev/tcp/127.0.0.1/${PORT}") 2>/dev/null; then
        exec 3>&-
        ready=true
        break
    fi
    sleep 0.2
done

if [ "${ready}" != true ]; then
    echo "krb5kdc did not listen on port ${PORT}" >&2
    cat "${TMP}/kdc.log" >&2
    exit 1
fi

export KRB5_TEST_PORT="${PORT}"
export KRB5_TEST_REALM="${REALM}"
export KRB5_TEST_USER="${USER}"
export KRB5_TEST_PASS="${PASS}"
export KRB5_TEST_KEYTAB="${KRB5_KTNAME}"
export ERL_LIBS="${ROOT}/_build/test/lib:${ROOT}/_build/test/checkouts"

escript "${ROOT}/test/ejabberd_sasl_gssapi_kdc_test.escript"
