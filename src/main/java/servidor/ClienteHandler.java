package servidor;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import util.CertificateUtils;
import util.CryptoUtil;
import util.SobreDigital;

import java.io.*;
import java.net.Socket;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Map;

/**
 * Gestiona la comunicación con un cliente individual. Implementa:
 * 1. Intercambio de certificados
 * 2. Validación de certificado del cliente contra la CA
 * 3. Protocolo de challenge-response para autenticación
 * 4. Comunicación segura mediante sobres digitales
 */
public class ClienteHandler implements Runnable {
    private static final Logger logger = LogManager.getLogger(ClienteHandler.class);
    private static final int NONCE_SIZE_BYTES = 32; // 256 bits
    private static final long CHALLENGE_TIMEOUT_MS = 30000; // 30 segundos

    private final Socket socket;
    private final X509Certificate certificadoCA;
    private final X509Certificate certificadoServidor;
    private final PrivateKey clavePrivadaServidor;
    private final Map<String, ClienteHandler> clientesAutenticados;

    private X509Certificate certificadoCliente;
    private String clienteCN;
    private DataInputStream in;
    private DataOutputStream out;

    public ClienteHandler(Socket socket, X509Certificate certificadoCA, X509Certificate certificadoServidor,
                          PrivateKey clavePrivadaServidor, Map<String, ClienteHandler> clientesAutenticados) {
        this.socket = socket;
        this.certificadoCA = certificadoCA;
        this.certificadoServidor = certificadoServidor;
        this.clavePrivadaServidor = clavePrivadaServidor;
        this.clientesAutenticados = clientesAutenticados;
    }

    @Override
    public void run() {
        try {
            in = new DataInputStream(socket.getInputStream());
            out = new DataOutputStream(socket.getOutputStream());

            logger.info("Cliente conectado desde " + socket.getRemoteSocketAddress());

            // PASO 1: Enviar certificado del servidor al cliente
            byte[] certServidorBytes = certificadoServidor.getEncoded();
            out.writeInt(certServidorBytes.length);
            out.write(certServidorBytes);
            logger.info("Certificado del servidor enviado al cliente");

            // PASO 2: Recibir certificado del cliente
            int tamanoCertCliente = in.readInt();
            byte[] certClienteBytes = new byte[tamanoCertCliente];
            in.readFully(certClienteBytes);
            certificadoCliente = CertificateUtils.parseCertificate(certClienteBytes);
            clienteCN = extraerCN(certificadoCliente.getSubjectX500Principal().getName());
            logger.info("Certificado del cliente recibido: CN=" + clienteCN);

            // PASO 3: Validar certificado del cliente
            try {
                CertificateUtils.verifyCertificate(certificadoCliente, certificadoCA);
                logger.info("Certificado del cliente validado exitosamente");
            } catch (Exception e) {
                logger.error("Certificado del cliente inválido: " + e.getMessage());
                out.writeUTF("CERT_INVALID");
                return;
            }

            // PASO 4: Generar y enviar reto (nonce)
            byte[] nonce = CryptoUtil.generarNonce(NONCE_SIZE_BYTES);
            long timestampReto = System.currentTimeMillis();
            out.writeInt(nonce.length);
            out.write(nonce);
            logger.info("Reto (nonce) de " + NONCE_SIZE_BYTES + " bytes enviado al cliente");

            // PASO 5: Recibir reto firmado del cliente
            int tamanoRetoRecibido = in.readInt();
            byte[] retoRecibido = new byte[tamanoRetoRecibido];
            in.readFully(retoRecibido);

            int tamanoFirma = in.readInt();
            byte[] firma = new byte[tamanoFirma];
            in.readFully(firma);

            // PASO 6: Verificar la firma del reto
            if (!Arrays.equals(nonce, retoRecibido)) {
                logger.error("El reto recibido no coincide con el enviado");
                out.writeUTF("AUTH_FAIL");
                return;
            }

            long tiempoTranscurrido = System.currentTimeMillis() - timestampReto;
            if (tiempoTranscurrido > CHALLENGE_TIMEOUT_MS) {
                logger.error("Timeout en el challenge-response: " + tiempoTranscurrido + "ms");
                out.writeUTF("AUTH_TIMEOUT");
                return;
            }

            PublicKey clavePublicaCliente = certificadoCliente.getPublicKey();
            boolean firmaValida = CryptoUtil.verificarFirmaSHA256(retoRecibido, firma, clavePublicaCliente);

            if (!firmaValida) {
                logger.error("Firma del reto inválida para CN=" + clienteCN);
                out.writeUTF("AUTH_FAIL");
                return;
            }

            // PASO 7: Autenticación exitosa
            logger.info("✓ Cliente CN=" + clienteCN + " autenticado exitosamente vía certificado");
            out.writeUTF("AUTH_OK");
            out.writeUTF(clienteCN); // Enviar ID de sesión (CN del cliente)

            // Registrar cliente autenticado
            clientesAutenticados.put(clienteCN, this);

            // PASO 7.5: Distribuir certificados automáticamente
            distribuirCertificados();

            // PASO 8: Loop de comunicación con sobres digitales
            manejarComunicacion();

        } catch (Exception e) {
            logger.error("Error en ClienteHandler: " + e.getMessage(), e);
        } finally {
            if (clienteCN != null) {
                clientesAutenticados.remove(clienteCN);
                logger.info("Cliente CN=" + clienteCN + " desconectado");
            }
            try {
                socket.close();
            } catch (IOException e) {
                logger.error("Error al cerrar socket: " + e.getMessage());
            }
        }
    }

    private void manejarComunicacion() throws Exception {
        while (true) {
            try {
                // Recibir sobre digital
                int tamanoSobre = in.readInt();
                byte[] sobreBytes = new byte[tamanoSobre];
                in.readFully(sobreBytes);
                String sobreJson = new String(sobreBytes, "UTF-8");

                SobreDigital sobre = SobreDigital.fromJson(sobreJson);

                // Verificar destinatario
                String destinatario = sobre.getDestinatario();
                if (destinatario.equals("SERVIDOR")) {
                    // Mensaje para el servidor (ej: comandos, listar usuarios)
                    procesarComandoServidor(sobre);
                } else {
                    // Rutear mensaje a otro cliente
                    rutearMensaje(sobre, destinatario);
                }
            } catch (EOFException e) {
                logger.info("Cliente CN=" + clienteCN + " cerró la conexión");
                break;
            }
        }
    }

    private void procesarComandoServidor(SobreDigital sobre) throws Exception {
        // Descifrar y verificar el sobre
        String mensaje = sobre.abrirSobre(clavePrivadaServidor, certificadoCliente.getPublicKey());

        logger.info("Comando recibido de CN=" + clienteCN + ": " + mensaje);

        if (mensaje.startsWith("LISTAR")) {
            // Enviar lista de usuarios conectados
            StringBuilder lista = new StringBuilder("Usuarios conectados:\n");
            for (String cn : clientesAutenticados.keySet()) {
                lista.append("- ").append(cn).append("\n");
            }

            // Crear sobre de respuesta
            SobreDigital respuesta = SobreDigital.crearSobre(
                "SERVIDOR",
                clienteCN,
                lista.toString(),
                clavePrivadaServidor,
                certificadoCliente.getPublicKey()
            );

            enviarSobre(respuesta);
        } else if (mensaje.startsWith("GET_CERT:")) {
            // Solicitud de certificado de otro usuario
            String usuarioSolicitado = mensaje.substring(9).trim();
            ClienteHandler clienteSolicitado = clientesAutenticados.get(usuarioSolicitado);
            
            if (clienteSolicitado == null) {
                // Usuario no encontrado
                SobreDigital respuesta = SobreDigital.crearSobre(
                    "SERVIDOR",
                    clienteCN,
                    "ERROR:Usuario no conectado",
                    clavePrivadaServidor,
                    certificadoCliente.getPublicKey()
                );
                enviarSobre(respuesta);
            } else {
                // Enviar certificado del usuario solicitado
                X509Certificate certSolicitado = clienteSolicitado.getCertificadoCliente();
                String certBase64 = java.util.Base64.getEncoder().encodeToString(certSolicitado.getEncoded());
                
                SobreDigital respuesta = SobreDigital.crearSobre(
                    "SERVIDOR",
                    clienteCN,
                    "CERT:" + usuarioSolicitado + ":" + certBase64,
                    clavePrivadaServidor,
                    certificadoCliente.getPublicKey()
                );
                enviarSobre(respuesta);
                logger.info("Certificado de " + usuarioSolicitado + " enviado a " + clienteCN);
            }
        } else if (mensaje.equals("SALIR")) {
            logger.info("Cliente CN=" + clienteCN + " solicitó desconexión");
            throw new EOFException("Desconexión solicitada");
        }
    }

    private void rutearMensaje(SobreDigital sobre, String destinatarioCN) throws Exception {
        ClienteHandler destinatario = clientesAutenticados.get(destinatarioCN);

        if (destinatario == null) {
            logger.warn("Destinatario CN=" + destinatarioCN + " no encontrado");
            // Enviar notificación de error al remitente
            SobreDigital error = SobreDigital.crearSobre(
                "SERVIDOR",
                clienteCN,
                "ERROR: Usuario " + destinatarioCN + " no está conectado",
                clavePrivadaServidor,
                certificadoCliente.getPublicKey()
            );
            enviarSobre(error);
            return;
        }

        logger.info("Ruteando mensaje de CN=" + clienteCN + " a CN=" + destinatarioCN);
        destinatario.enviarSobre(sobre);
    }

    public synchronized void enviarSobre(SobreDigital sobre) throws Exception {
        String sobreJson = sobre.toJson();
        byte[] sobreBytes = sobreJson.getBytes("UTF-8");
        out.writeInt(sobreBytes.length);
        out.write(sobreBytes);
        out.flush();
    }

    /**
     * Distribuye certificados automáticamente cuando un nuevo cliente se autentica:
     * 1. Envía el certificado del nuevo cliente a todos los clientes existentes
     * 2. Envía los certificados de todos los clientes existentes al nuevo cliente
     */
    private void distribuirCertificados() {
        try {
            String certNuevoBase64 = java.util.Base64.getEncoder().encodeToString(certificadoCliente.getEncoded());
            
            // 1. Notificar a todos los clientes existentes sobre el nuevo usuario
            for (ClienteHandler otroCliente : clientesAutenticados.values()) {
                if (otroCliente != this && otroCliente.getClienteCN() != null) {
                    try {
                        SobreDigital notificacion = SobreDigital.crearSobre(
                            "SERVIDOR",
                            otroCliente.getClienteCN(),
                            "CERT:" + clienteCN + ":" + certNuevoBase64,
                            clavePrivadaServidor,
                            otroCliente.getCertificadoCliente().getPublicKey()
                        );
                        otroCliente.enviarSobre(notificacion);
                        logger.info("Certificado de " + clienteCN + " enviado a " + otroCliente.getClienteCN());
                    } catch (Exception e) {
                        logger.warn("No se pudo enviar certificado a " + otroCliente.getClienteCN() + ": " + e.getMessage());
                    }
                }
            }
            
            // 2. Enviar certificados de todos los usuarios existentes al nuevo cliente
            for (ClienteHandler otroCliente : clientesAutenticados.values()) {
                if (otroCliente != this && otroCliente.getClienteCN() != null) {
                    try {
                        String certOtroBase64 = java.util.Base64.getEncoder().encodeToString(
                            otroCliente.getCertificadoCliente().getEncoded()
                        );
                        
                        SobreDigital certificado = SobreDigital.crearSobre(
                            "SERVIDOR",
                            clienteCN,
                            "CERT:" + otroCliente.getClienteCN() + ":" + certOtroBase64,
                            clavePrivadaServidor,
                            certificadoCliente.getPublicKey()
                        );
                        enviarSobre(certificado);
                        logger.info("Certificado de " + otroCliente.getClienteCN() + " enviado a " + clienteCN);
                    } catch (Exception e) {
                        logger.warn("No se pudo enviar certificado de " + otroCliente.getClienteCN() + " a " + clienteCN);
                    }
                }
            }
            
            logger.info("Distribución automática de certificados completada para " + clienteCN);
        } catch (Exception e) {
            logger.error("Error en distribución de certificados: " + e.getMessage(), e);
        }
    }
    
    private String extraerCN(String dn) {
        // Extraer CN del Distinguished Name (ej: "CN=Cliente1, O=WhatsUp" -> "Cliente1")
        String[] partes = dn.split(",");
        for (String parte : partes) {
            parte = parte.trim();
            if (parte.startsWith("CN=")) {
                return parte.substring(3);
            }
        }
        return dn; // Fallback
    }

    public String getClienteCN() {
        return clienteCN;
    }

    public X509Certificate getCertificadoCliente() {
        return certificadoCliente;
    }
}

