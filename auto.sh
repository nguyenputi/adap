#!/usr/bin/env bash
set -euo pipefail

PKI="/opt/abc-pki"
ROOT="$PKI/root"

# ============================================================
# Configuration
# ============================================================

DAYS_IMM=3650
DAYS_CERT=825

# ============================================================
# Functions
# ============================================================

create_imm() {
    local REGION="$1"
    local CN="$2"

    local DIR="$PKI/intermediate/$REGION"
    local KEY="$DIR/imm-$REGION.key"
    local CSR="$DIR/imm-$REGION.csr"
    local CRT="$DIR/imm-$REGION.crt"
    local EXT="$DIR/imm-$REGION.ext"
    local SRL="$DIR/imm-$REGION.srl"

    echo "[+] Creating IMM-$REGION"

    openssl genrsa \
        -out "$KEY" \
        4096

    chmod 600 "$KEY"

    openssl req \
        -new \
        -key "$KEY" \
        -out "$CSR" \
        -subj "/C=VN/O=ABC/OU=IT/CN=$CN"

    cat > "$EXT" <<EOF
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

    openssl x509 \
        -req \
        -in "$CSR" \
        -CA "$ROOT/root.crt" \
        -CAkey "$ROOT/root.key" \
        -CAserial "$ROOT/root.srl" \
        -out "$CRT" \
        -days "$DAYS_IMM" \
        -sha256 \
        -extfile "$EXT"

    touch "$SRL"

    echo "[OK] IMM-$REGION created"
    echo
}

create_service() {
    local REGION="$1"
    local TYPE="$2"
    local DOMAIN="$3"

    local DIR="$PKI/certs/$REGION/$TYPE"
    local IMM_DIR="$PKI/intermediate/$REGION"

    local KEY="$DIR/svc-$REGION-$TYPE.key"
    local CSR="$DIR/svc-$REGION-$TYPE.csr"
    local CRT="$DIR/svc-$REGION-$TYPE.crt"
    local EXT="$DIR/svc-$REGION-$TYPE.ext"

    echo "[+] Creating $REGION $TYPE certificate"

    # --------------------------------------------------------
    # Generate private key
    # --------------------------------------------------------

    if [[ "$TYPE" == "rsa" ]]; then

        openssl genrsa \
            -out "$KEY" \
            2048

    elif [[ "$TYPE" == "ecdsa" ]]; then

        openssl ecparam \
            -name prime256v1 \
            -genkey \
            -noout \
            -out "$KEY"

    else
        echo "[ERROR] Unknown key type: $TYPE"
        exit 1
    fi

    chmod 600 "$KEY"

    # --------------------------------------------------------
    # CSR
    # --------------------------------------------------------

    openssl req \
        -new \
        -key "$KEY" \
        -out "$CSR" \
        -subj "/C=VN/O=ABC/OU=IT/CN=$DOMAIN"

    # --------------------------------------------------------
    # Certificate extensions
    # --------------------------------------------------------

    if [[ "$TYPE" == "rsa" ]]; then

        cat > "$EXT" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:$DOMAIN
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

    else

        cat > "$EXT" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$DOMAIN
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

    fi

    # --------------------------------------------------------
    # IMM signs Service Certificate
    # --------------------------------------------------------

    openssl x509 \
        -req \
        -in "$CSR" \
        -CA "$IMM_DIR/imm-$REGION.crt" \
        -CAkey "$IMM_DIR/imm-$REGION.key" \
        -CAserial "$IMM_DIR/imm-$REGION.srl" \
        -out "$CRT" \
        -days "$DAYS_CERT" \
        -sha256 \
        -extfile "$EXT"

    echo "[OK] $REGION $TYPE certificate created"
    echo
}

verify_service() {
    local REGION="$1"
    local TYPE="$2"

    local IMM="$PKI/intermediate/$REGION/imm-$REGION.crt"
    local CRT="$PKI/certs/$REGION/$TYPE/svc-$REGION-$TYPE.crt"

    echo "[+] Verifying $CRT"

    openssl verify \
        -CAfile "$ROOT/root.crt" \
        -untrusted "$IMM" \
        "$CRT"

    echo
}

# ============================================================
# Prepare directories
# ============================================================

mkdir -p \
    "$PKI/intermediate/north" \
    "$PKI/intermediate/middle" \
    "$PKI/intermediate/south"

mkdir -p \
    "$PKI/certs/north/rsa" \
    "$PKI/certs/north/ecdsa" \
    "$PKI/certs/middle/rsa" \
    "$PKI/certs/middle/ecdsa" \
    "$PKI/certs/south/rsa" \
    "$PKI/certs/south/ecdsa"

# ============================================================
# Create Intermediate CAs
# ============================================================

create_imm \
    "north" \
    "ABC North Intermediate CA"

create_imm \
    "middle" \
    "ABC Middle Intermediate CA"

create_imm \
    "south" \
    "ABC South Intermediate CA"

# ============================================================
# Create Service Certificates
# ============================================================

create_service \
    "north" \
    "rsa" \
    "svc.north.abc.local"

create_service \
    "north" \
    "ecdsa" \
    "svc.north.abc.local"

create_service \
    "middle" \
    "rsa" \
    "svc.middle.abc.local"

create_service \
    "middle" \
    "ecdsa" \
    "svc.middle.abc.local"

create_service \
    "south" \
    "rsa" \
    "svc.south.abc.local"

create_service \
    "south" \
    "ecdsa" \
    "svc.south.abc.local"

# ============================================================
# Verify everything
# ============================================================

echo "============================================================"
echo "VERIFY NORTH"
echo "============================================================"

verify_service north rsa
verify_service north ecdsa

echo "============================================================"
echo "VERIFY MIDDLE"
echo "============================================================"

verify_service middle rsa
verify_service middle ecdsa

echo "============================================================"
echo "VERIFY SOUTH"
echo "============================================================"

verify_service south rsa
verify_service south ecdsa

echo "============================================================"
echo "[SUCCESS] ABC PKI generation completed"
echo "============================================================"