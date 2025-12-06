#!/bin/bash
# Script para ejecutar un cliente WhatsUp

echo "════════════════════════════════════════════"
echo "  Cliente WhatsUp - Chat Seguro"
echo "════════════════════════════════════════════"
echo ""

# Verificar que existan los certificados
if [ ! -f "src/main/resources/certs/ca_cert.pem" ]; then
    echo "⚠️  Los certificados no existen."
    echo "   Ejecuta primero: ./generar_certificados.sh"
    echo ""
    exit 1
fi

echo "✓ Certificados encontrados"
echo "✓ Conectando al servidor..."
echo ""

mvn exec:java -Dexec.mainClass="cliente.Cliente"
