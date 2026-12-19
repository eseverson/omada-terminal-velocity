#!/usr/bin/env bash
# Step 1 of the PoC: pull the rtty server identity out of a local Omada Software Controller and
# write real.chain / real.key, which is what the switch's rtty client pins.
#
# Usage: ./extract-cert.sh [output-dir]              # controller in a container, default below
#        OMADA_CONTAINER=omada ./extract-cert.sh
#        OMADA_LIB=/opt/tplink/EAPController/lib ./extract-cert.sh   # controller installed locally
#
# Needs javac (JDK 17+) and openssl. Everything stays on this host.
set -euo pipefail

OUT=${1:-$PWD}
CONTAINER=${OMADA_CONTAINER:-omada-tmp}
LIB=${OMADA_LIB:-/opt/tplink/EAPController/lib}
CERT_LIT=${CERT_LIT:-nJvGN58W7YhR16dfOTe/Kg==}
KS_LIT=${KS_LIT:-AErOp+t+jvKQ70vhvR2xag==}

say() { printf '%s\n' "$*" >&2; }

command -v javac >/dev/null || { say "need a JDK (javac) to compile Dec.java"; exit 1; }
javac --release 17 -d "$OUT" "$(dirname "$0")/Dec.java"

if [ -d "$LIB" ]; then
	say "running against the local controller classpath $LIB"
	( cd "$OUT" && java -cp ".:$LIB/*" Dec "$CERT_LIT" "$KS_LIT" )
else
	say "running inside container $CONTAINER (it has the JRE and the jars)"
	docker cp "$OUT/Dec.class" "$CONTAINER:/tmp/Dec.class" >/dev/null
	docker exec "$CONTAINER" sh -c \
		"cd /tmp && java -cp '/tmp:$LIB/*' Dec '$CERT_LIT' '$KS_LIT'" | grep -vE 'SLF4J|WARN'
	docker cp "$CONTAINER:/tmp/cert.p12" "$OUT/cert.p12" >/dev/null
fi

# The password printed by Dec for the cert literal; hardcoded in 5.15.24.19.
P12_PASS=${P12_PASS:-smbSDN415}

openssl pkcs12 -in "$OUT/cert.p12" -passin "pass:$P12_PASS" -nokeys -out "$OUT/real.chain"
openssl pkcs12 -in "$OUT/cert.p12" -passin "pass:$P12_PASS" -nocerts -nodes -out "$OUT/real.key"
chmod 600 "$OUT/real.key"

say "--- chain the switch pins ---"
openssl crl2pkcs7 -nocrl -certfile "$OUT/real.chain" | openssl pkcs7 -print_certs -noout
say "wrote $OUT/real.chain and $OUT/real.key"
