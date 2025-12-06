#!/bin/bash
# Script para ejecutar el servidor WhatsUp

echo "════════════════════════════════════════════"
echo "  Iniciando Servidor WhatsUp"
echo "════════════════════════════════════════════"
echo ""

# Verificar que existan los certificados
if [ ! -f "src/main/resources/certs/server_cert.pem" ]; then
    echo "⚠️  Los certificados no existen."
    echo "   Ejecuta primero: ./generar_certificados.sh"
    echo ""
    exit 1
fi

echo "✓ Certificados encontrados"
echo "✓ Iniciando servidor en puerto 5000..."
echo ""

mvn exec:java -Dexec.mainClass="servidor.Servidor"
