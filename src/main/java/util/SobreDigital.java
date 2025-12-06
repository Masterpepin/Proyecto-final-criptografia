package util;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;

/**
 * Implementación de Sobre Digital según la rúbrica del proyecto WhatsUp.
 * 
 * Estructura:
 * - ENCABEZADO: remitente, destinatario, timestamp, algoritmos
 * - CLAVE_SESION_CIFRADA: clave AES-256 cifrada con RSA del destinatario
 * - MENSAJE_CIFRADO: mensaje cifrado con AES-256-CBC
 * - FIRMA_DIGITAL: firma RSA-SHA256 del mensaje original en texto plano
 * 
 * Proceso de creación:
 * 1. Generar clave AES-256 aleatoria (K_sesion)
 * 2. Cifrar mensaje M con AES-256-CBC usando K_sesion e IV aleatorio
 * 3. Cifrar K_sesion con clave pública RSA del destinatario
 * 4. Firmar SHA-256(M) con clave privada del remitente
 * 5. Ensamblar sobre con todos los componentes
 * 
 * Proceso de apertura:
 * 1. Descifrar K_sesion con clave privada RSA del destinatario
 * 2. Descifrar mensaje C con AES-256-CBC usando K_sesion e IV
 * 3. Verificar firma RSA-SHA256 con clave pública del remitente
 * 4. Retornar mensaje M si la firma es válida
 */
public class SobreDigital {
    
    private Header header;
    private String encryptedKey;      // Base64(K_sesion cifrada con RSA)
    private String encryptedMessage;  // Base64(mensaje cifrado con AES)
    private String signature;          // Base64(firma RSA-SHA256 del mensaje)
    private String iv;                 // Base64(IV usado para AES-CBC)
    
    private static final Gson gson = new GsonBuilder().setPrettyPrinting().create();
    
    public static class Header {
        private String from;
        private String to;
        private long timestamp;
        private String symAlgorithm;
        private String asymAlgorithm;
        
        public Header(String from, String to, long timestamp) {
            this.from = from;
            this.to = to;
            this.timestamp = timestamp;
            this.symAlgorithm = "AES-256-CBC";
            this.asymAlgorithm = "RSA-2048";
        }
        
        public String getFrom() { return from; }
        public String getTo() { return to; }
        public long getTimestamp() { return timestamp; }
        public String getSymAlgorithm() { return symAlgorithm; }
        public String getAsymAlgorithm() { return asymAlgorithm; }
    }
    
    /**
     * Crea un sobre digital completo cifrando el mensaje para el destinatario
     * y firmándolo con la clave privada del remitente.
     */
    public static SobreDigital crearSobre(String remitente, String destinatario, 
                                          String mensaje, PrivateKey clavePrivadaRemitente,
                                          PublicKey clavePublicaDestinatario) throws Exception {
        SobreDigital sobre = new SobreDigital();
        
        // PASO 1: Preparar encabezado
        sobre.header = new Header(remitente, destinatario, System.currentTimeMillis());
        
        // PASO 2: Generar clave de sesión AES-256 aleatoria
        SecretKey kSesion = CryptoUtil.generarLlaveAES256();
        
        // PASO 3: Generar IV aleatorio para AES-CBC
        byte[] iv = CryptoUtil.generarIV();
        sobre.iv = Base64.getEncoder().encodeToString(iv);
        
        // PASO 4: Cifrar mensaje con AES-256-CBC
        byte[] mensajeBytes = mensaje.getBytes(StandardCharsets.UTF_8);
        byte[] mensajeCifrado = CryptoUtil.cifrarAES(mensajeBytes, kSesion, iv);
        sobre.encryptedMessage = Base64.getEncoder().encodeToString(mensajeCifrado);
        
        // PASO 5: Cifrar clave de sesión con RSA (clave pública del destinatario)
        byte[] kSesionBytes = kSesion.getEncoded();
        byte[] kSesionCifrada = CryptoUtil.cifrarRSA(kSesionBytes, clavePublicaDestinatario);
        sobre.encryptedKey = Base64.getEncoder().encodeToString(kSesionCifrada);
        
        // PASO 6: Firmar el mensaje original con clave privada del remitente
        byte[] firma = CryptoUtil.firmarSHA256(mensajeBytes, clavePrivadaRemitente);
        sobre.signature = Base64.getEncoder().encodeToString(firma);
        
        return sobre;
    }
    
    /**
     * Abre el sobre digital: descifra el mensaje y verifica la firma.
     * Lanza excepción si la firma es inválida.
     */
    public String abrirSobre(PrivateKey clavePrivadaDestinatario, 
                             PublicKey clavePublicaRemitente) throws Exception {
        // PASO 1: Descifrar clave de sesión con clave privada del destinatario
        byte[] kSesionCifrada = Base64.getDecoder().decode(encryptedKey);
        byte[] kSesionBytes = CryptoUtil.descifrarRSA(kSesionCifrada, clavePrivadaDestinatario);
        SecretKey kSesion = new SecretKeySpec(kSesionBytes, "AES");
        
        // PASO 2: Descifrar mensaje con AES-256-CBC
        byte[] ivBytes = Base64.getDecoder().decode(iv);
        byte[] mensajeCifrado = Base64.getDecoder().decode(encryptedMessage);
        byte[] mensajeBytes = CryptoUtil.descifrarAES(mensajeCifrado, kSesion, ivBytes);
        String mensaje = new String(mensajeBytes, StandardCharsets.UTF_8);
        
        // PASO 3: Verificar firma digital
        byte[] firma = Base64.getDecoder().decode(signature);
        boolean firmaValida = CryptoUtil.verificarFirmaSHA256(mensajeBytes, firma, clavePublicaRemitente);
        
        if (!firmaValida) {
            throw new SecurityException("Firma digital inválida. El mensaje puede haber sido alterado.");
        }
        
        return mensaje;
    }
    
    /**
     * Serializa el sobre a JSON para transmisión.
     */
    public String toJson() {
        return gson.toJson(this);
    }
    
    /**
     * Deserializa un sobre desde JSON.
     */
    public static SobreDigital fromJson(String json) {
        return gson.fromJson(json, SobreDigital.class);
    }
    
    public String getRemitente() {
        return header != null ? header.from : null;
    }
    
    public String getDestinatario() {
        return header != null ? header.to : null;
    }
    
    public long getTimestamp() {
        return header != null ? header.timestamp : 0;
    }
}
