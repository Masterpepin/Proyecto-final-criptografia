package util;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;

/**
 * Utilidades para cargar certificados X.509 y llaves RSA en formato PEM
 * directamente desde el classpath. Facilita el consumo de la PKI definida
 * para el sistema WhatsUp.
 */
public final class CertificateUtils {

    private static final ClassLoader CLASS_LOADER = CertificateUtils.class.getClassLoader();

    private CertificateUtils() {
        // Utilidad estática
    }

    public static X509Certificate loadCertificateFromResource(String resourcePath) throws Exception {
        try (InputStream is = openResource(resourcePath)) {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            return (X509Certificate) factory.generateCertificate(is);
        }
    }

    public static X509Certificate parseCertificate(byte[] certificateBytes) throws Exception {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        try (InputStream is = new java.io.ByteArrayInputStream(certificateBytes)) {
            return (X509Certificate) factory.generateCertificate(is);
        }
    }

    public static PrivateKey loadPrivateKeyFromResource(String resourcePath) throws Exception {
        byte[] keyBytes = readPemSection(resourcePath, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----");
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(keyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return keyFactory.generatePrivate(keySpec);
    }

    public static PublicKey loadPublicKeyFromResource(String resourcePath) throws Exception {
        byte[] keyBytes = readPemSection(resourcePath, "-----BEGIN PUBLIC KEY-----", "-----END PUBLIC KEY-----");
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(keyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return keyFactory.generatePublic(keySpec);
    }

    public static void verifyCertificate(X509Certificate certificate, X509Certificate issuerCertificate) throws Exception {
        certificate.checkValidity();
        PublicKey issuerKey = issuerCertificate.getPublicKey();
        certificate.verify(issuerKey);
    }

    private static byte[] readPemSection(String resourcePath, String beginMarker, String endMarker) throws IOException {
        StringBuilder builder = new StringBuilder();
        boolean insideSection = false;

        try (InputStream is = openResource(resourcePath);
             BufferedReader reader = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.contains(beginMarker)) {
                    insideSection = true;
                    continue;
                }
                if (line.contains(endMarker)) {
                    break;
                }
                if (insideSection) {
                    builder.append(line.trim());
                }
            }
        }

        if (builder.length() == 0) {
            throw new IOException("No se encontró la sección PEM esperada en " + resourcePath);
        }

        return Base64.getDecoder().decode(builder.toString());
    }

    private static InputStream openResource(String resourcePath) throws IOException {
        InputStream is = CLASS_LOADER.getResourceAsStream(resourcePath);
        if (is == null) {
            throw new IOException("No se pudo abrir el recurso: " + resourcePath);
        }
        return is;
    }
}
