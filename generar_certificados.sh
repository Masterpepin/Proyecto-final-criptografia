#!/bin/bash
# Script para generar infraestructura PKI completa para WhatsUp
# Genera CA raíz, certificado del servidor y 3 clientes

set -e

echo "╔══════════════════════════════════════════════════════╗"
echo "║   Generador de Certificados PKI para WhatsUp        ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""

# Crear directorio para certificados
mkdir -p src/main/resources/certs
cd src/main/resources/certs

# ========================================
# 1. CREAR AUTORIDAD CERTIFICADORA (CA)
# ========================================
echo "[1/4] Generando Autoridad Certificadora (CA)..."

# Generar clave privada de la CA (4096 bits para mayor seguridad)
openssl genrsa -out ca_key.pem 4096

# Crear certificado autofirmado de la CA (válido por 10 años)
openssl req -x509 -new -key ca_key.pem -days 3650 -out ca_cert.pem \
  -subj "/C=MX/ST=CDMX/L=Ciudad de Mexico/O=WhatsUp/OU=Security/CN=WhatsUp-Root-CA"

echo "✓ CA generada exitosamente"
echo ""

# ========================================
# 2. GENERAR CERTIFICADO DEL SERVIDOR
# ========================================
echo "[2/4] Generando certificado del servidor..."

# Generar clave privada del servidor
openssl genrsa -out server_key_raw.pem 4096

# Crear solicitud de certificado (CSR)
openssl req -new -key server_key_raw.pem -out server.csr \
  -subj "/C=MX/ST=CDMX/L=Ciudad de Mexico/O=WhatsUp/OU=Servers/CN=Servidor-WhatsUp"

# Firmar el CSR con la CA (válido por 825 días ~2 años)
openssl x509 -req -in server.csr -CA ca_cert.pem -CAkey ca_key.pem \
  -CAcreateserial -out server_cert.pem -days 825 -sha256

# Convertir clave privada a formato PKCS#8 sin cifrar (requerido por Java)
openssl pkcs8 -topk8 -nocrypt -in server_key_raw.pem -out server_key.pem

# Limpiar archivos temporales
rm server_key_raw.pem server.csr

echo "✓ Certificado del servidor generado"
echo ""

# ========================================
# 3. GENERAR CERTIFICADOS DE CLIENTES
# ========================================
echo "[3/4] Generando certificados para 3 clientes..."

for i in 1 2 3; do
    echo "  → Generando cliente$i..."
    
    # Generar clave privada del cliente
    openssl genrsa -out cliente${i}_key_raw.pem 4096
    
    # Crear CSR
    openssl req -new -key cliente${i}_key_raw.pem -out cliente${i}.csr \
      -subj "/C=MX/ST=CDMX/L=Ciudad de Mexico/O=WhatsUp/OU=Users/CN=Cliente${i}"
    
    # Firmar con la CA
    openssl x509 -req -in cliente${i}.csr -CA ca_cert.pem -CAkey ca_key.pem \
      -CAcreateserial -out cliente${i}_cert.pem -days 825 -sha256
    
    # Convertir a PKCS#8
    openssl pkcs8 -topk8 -nocrypt -in cliente${i}_key_raw.pem -out cliente${i}_key.pem
    
    # Limpiar temporales
    rm cliente${i}_key_raw.pem cliente${i}.csr
    
    echo "  ✓ cliente$i listo"
done

echo ""
echo "✓ Certificados de clientes generados"
echo ""

# ========================================
# 4. VERIFICACIÓN Y RESUMEN
# ========================================
echo "[4/4] Verificando certificados generados..."

# Verificar certificado del servidor
openssl verify -CAfile ca_cert.pem server_cert.pem > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "  ✓ server_cert.pem verificado contra CA"
else
    echo "  ✗ Error verificando server_cert.pem"
fi

# Verificar certificados de clientes
for i in 1 2 3; do
    openssl verify -CAfile ca_cert.pem cliente${i}_cert.pem > /dev/null 2>&1
    if [ $? -eq 0 ]; then
        echo "  ✓ cliente${i}_cert.pem verificado contra CA"
    else
        echo "  ✗ Error verificando cliente${i}_cert.pem"
    fi
done

# Limpiar archivo serial de la CA
rm -f ca_cert.srl

echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║          GENERACIÓN COMPLETADA EXITOSAMENTE          ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""
echo "Archivos generados en src/main/resources/certs/:"
echo "  - ca_cert.pem           (Certificado CA raíz)"
echo "  - ca_key.pem            (Clave privada CA - MANTENER SEGURA)"
echo "  - server_cert.pem       (Certificado servidor)"
echo "  - server_key.pem        (Clave privada servidor)"
echo "  - cliente1_cert.pem     (Certificado cliente 1)"
echo "  - cliente1_key.pem      (Clave privada cliente 1)"
echo "  - cliente2_cert.pem     (Certificado cliente 2)"
echo "  - cliente2_key.pem      (Clave privada cliente 2)"
echo "  - cliente3_cert.pem     (Certificado cliente 3)"
echo "  - cliente3_key.pem      (Clave privada cliente 3)"
echo ""
echo "IMPORTANTE: Guarda ca_key.pem en un lugar seguro y NO la"
echo "            compartas. Es necesaria para emitir nuevos certificados."
echo ""
