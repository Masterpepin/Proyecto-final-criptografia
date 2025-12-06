package cliente;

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
import java.util.Map;
import java.util.Scanner;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Cliente WhatsUp con autenticación basada en certificados X.509
 * y comunicación segura mediante sobres digitales.
 * 
 * Antes de ejecutar, asegúrate de tener:
 * - certs/ca_cert.pem (certificado de la CA raíz)
 * - certs/clienteN_cert.pem (certificado de este cliente)
 * - certs/clienteN_key.pem (clave privada de este cliente en PKCS#8)
 */
public class Cliente {
    private static final Logger logger = LogManager.getLogger(Cliente.class);
    private static final String HOST = "127.0.0.1";
    private static final int PUERTO = 5000;
    
    private X509Certificate certificadoCA;
    private X509Certificate certificadoServidor;
    private static X509Certificate miCertificado;
    private static PrivateKey miClavePrivada;
    private static String miCN;
    private static PublicKey clavePublicaServidor;
    // Caché de certificados de otros clientes
    private static final Map<String, X509Certificate> certificadosClientes = new ConcurrentHashMap<>();
    // Lista de usuarios conectados (actualizada con LISTAR)
    private static final java.util.Set<String> usuariosConectados = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private String clienteId;

    public Cliente(String clienteId) {
        this.clienteId = clienteId;
    }

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        System.out.print("╔══ WhatsUp - Sistema de Chat Seguro ══╗\n");
        System.out.print("Ingresa tu ID de cliente (ej: cliente1, cliente2, cliente3): ");
        String clienteId = scanner.nextLine().trim();

        Cliente cliente = new Cliente(clienteId);
        cliente.ejecutar(scanner);
    }

    private void ejecutar(Scanner scanner) {
        try {
            // Cargar infraestructura PKI del cliente
            cargarCertificados();

            // Conectar al servidor
            try (Socket socket = new Socket(HOST, PUERTO);
                 DataInputStream in = new DataInputStream(socket.getInputStream());
                 DataOutputStream out = new DataOutputStream(socket.getOutputStream())) {

                logger.info("✓ Conectado al servidor " + HOST + ":" + PUERTO);
                System.out.println("\n✓ Conectado al servidor WhatsUp\n");

                // FASE 1: INTERCAMBIO Y VALIDACIÓN DE CERTIFICADOS
                if (!intercambiarCertificados(in, out)) {
                    System.out.println("✗ Error en validación de certificados");
                    return;
                }

                // FASE 2: CHALLENGE-RESPONSE
                if (!completarChallengeResponse(in, out)) {
                    System.out.println("✗ Autenticación fallida");
                    return;
                }

                System.out.println("✓ Autenticación exitosa como: " + miCN);
                System.out.println("\n─── Comandos disponibles ───");
                System.out.println("  LISTAR - Ver usuarios conectados");
                System.out.println("  @usuario mensaje - Enviar mensaje privado");
                System.out.println("  SALIR - Cerrar sesión\n");

                // FASE 3: LOOP DE COMUNICACIÓN CON SOBRES DIGITALES
                Thread receptorThread = new Thread(() -> manejarRecepcion(in));
                receptorThread.setDaemon(true);
                receptorThread.start();

                manejarEnvio(scanner, out);
            }

        } catch (Exception e) {
            logger.error("Error en el cliente: " + e.getMessage(), e);
            System.err.println("✗ Error: " + e.getMessage());
        }
    }

    private void cargarCertificados() throws Exception {
        // Cargar CA raíz
        certificadoCA = CertificateUtils.loadCertificateFromResource("certs/ca_cert.pem");
        logger.info("Certificado CA cargado");

        // Cargar certificado y clave privada del cliente
        String certPath = "certs/" + clienteId + "_cert.pem";
        String keyPath = "certs/" + clienteId + "_key.pem";

        miCertificado = CertificateUtils.loadCertificateFromResource(certPath);
        miClavePrivada = CertificateUtils.loadPrivateKeyFromResource(keyPath);
        miCN = extraerCN(miCertificado.getSubjectX500Principal().getName());

        logger.info("Certificado del cliente cargado: CN=" + miCN);

        // Validar que nuestro certificado fue emitido por la CA
        CertificateUtils.verifyCertificate(miCertificado, certificadoCA);
        logger.info("Certificado del cliente validado contra CA");
    }

    private boolean intercambiarCertificados(DataInputStream in, DataOutputStream out) throws Exception {
        // PASO 1: Recibir certificado del servidor
        int tamanoCert = in.readInt();
        byte[] certServidorBytes = new byte[tamanoCert];
        in.readFully(certServidorBytes);
        certificadoServidor = CertificateUtils.parseCertificate(certServidorBytes);
        logger.info("Certificado del servidor recibido");

        // PASO 2: Validar certificado del servidor
        try {
            CertificateUtils.verifyCertificate(certificadoServidor, certificadoCA);
            logger.info("✓ Certificado del servidor validado");
            clavePublicaServidor = certificadoServidor.getPublicKey();
        } catch (Exception e) {
            logger.error("✗ Certificado del servidor inválido: " + e.getMessage());
            return false;
        }

        // PASO 3: Enviar nuestro certificado al servidor
        byte[] miCertBytes = miCertificado.getEncoded();
        out.writeInt(miCertBytes.length);
        out.write(miCertBytes);
        logger.info("Certificado del cliente enviado");

        return true;
    }

    private boolean completarChallengeResponse(DataInputStream in, DataOutputStream out) throws Exception {
        // PASO 1: Recibir reto (nonce) del servidor
        int tamanoNonce = in.readInt();
        byte[] nonce = new byte[tamanoNonce];
        in.readFully(nonce);
        logger.info("Reto recibido: " + tamanoNonce + " bytes");

        // PASO 2: Firmar el reto con nuestra clave privada
        byte[] firma = CryptoUtil.firmarSHA256(nonce, miClavePrivada);
        logger.info("Reto firmado con clave privada");

        // PASO 3: Enviar reto original + firma
        out.writeInt(nonce.length);
        out.write(nonce);
        out.writeInt(firma.length);
        out.write(firma);
        logger.info("Respuesta del reto enviada");

        // PASO 4: Recibir resultado de autenticación
        String resultado = in.readUTF();
        if (resultado.equals("AUTH_OK")) {
            String sessionId = in.readUTF();
            logger.info("✓ Autenticación exitosa. Sesión: " + sessionId);
            return true;
        } else {
            logger.error("✗ Autenticación rechazada: " + resultado);
            return false;
        }
    }

    private void manejarEnvio(Scanner scanner, DataOutputStream out) throws Exception {
        while (true) {
            System.out.print("> ");
            String entrada = scanner.nextLine().trim();

            if (entrada.isEmpty()) {
                continue;
            }

            if (entrada.equalsIgnoreCase("SALIR")) {
                enviarSobre(out, "SERVIDOR", "SALIR");
                logger.info("Cerrando sesión...");
                break;
            } else if (entrada.equalsIgnoreCase("LISTAR")) {
                enviarSobre(out, "SERVIDOR", "LISTAR");
                // Esperar un momento para recibir la lista
                Thread.sleep(300);
                // Solicitar certificados de usuarios que no tengamos
                solicitarCertificadosFaltantes(out);
            } else if (entrada.startsWith("@")) {
                // Formato: @destinatario mensaje
                int espacioIdx = entrada.indexOf(' ');
                if (espacioIdx == -1) {
                    System.out.println("✗ Formato: @usuario mensaje");
                    continue;
                }
                String destinatario = entrada.substring(1, espacioIdx);
                String mensaje = entrada.substring(espacioIdx + 1);
                
                // Normalizar destinatario: primera letra mayúscula, resto minúscula
                destinatario = normalizarNombreUsuario(destinatario);
                
                enviarSobre(out, destinatario, mensaje);
                System.out.println("✓ Mensaje enviado a " + destinatario);
            } else {
                System.out.println("✗ Comando no reconocido. Usa: LISTAR, @usuario mensaje, SALIR");
            }
        }
    }

    private void manejarRecepcion(DataInputStream in) {
        try {
            while (true) {
                // Recibir sobre digital
                int tamanoSobre = in.readInt();
                byte[] sobreBytes = new byte[tamanoSobre];
                in.readFully(sobreBytes);
                String sobreJson = new String(sobreBytes, "UTF-8");

                SobreDigital sobre = SobreDigital.fromJson(sobreJson);
                String remitente = sobre.getRemitente();

                // Determinar clave pública para verificar firma
                PublicKey clavePublicaRemitente;
                if (remitente.equals("SERVIDOR")) {
                    clavePublicaRemitente = clavePublicaServidor;
                } else {
                        // Obtener certificado del remitente del caché
                    X509Certificate certRemitente = certificadosClientes.get(remitente);
                    if (certRemitente == null) {
                        // No tenemos el certificado - intentar obtenerlo
                        logger.warn("Certificado de " + remitente + " no encontrado en caché. Mensaje omitido.");
                        logger.info("Usa LISTAR para pre-cargar certificados de usuarios conectados");
                        continue; // Saltar este mensaje
                    }
                    clavePublicaRemitente = certRemitente.getPublicKey();
                }

                // Descifrar y verificar
                String mensaje = sobre.abrirSobre(miClavePrivada, clavePublicaRemitente);

                // Procesar respuestas especiales del servidor
                if (remitente.equals("SERVIDOR")) {
                    if (mensaje.startsWith("CERT:")) {
                        procesarCertificadoRecibido(mensaje);
                        continue; // No mostrar al usuario
                    } else if (mensaje.startsWith("Usuarios conectados:")) {
                        // Parsear lista de usuarios y solicitar sus certificados
                        solicitarCertificadosDeUsuarios(mensaje);
                    }
                }

                // Mostrar mensaje con indicador de verificación
                System.out.println("\n✓ [" + remitente + "]: " + mensaje);
                System.out.print("> ");
                System.out.flush();
            }
        } catch (EOFException e) {
            logger.info("Servidor cerró la conexión");
        } catch (Exception e) {
            logger.error("Error en recepción: " + e.getMessage());
        }
    }

    private static void procesarCertificadoRecibido(String mensaje) throws Exception {
        // Formato: "CERT:usuario:base64_cert"
        String[] partes = mensaje.split(":", 3);
        if (partes.length == 3) {
            String usuario = partes[1];
            String certBase64 = partes[2];
            
            byte[] certBytes = java.util.Base64.getDecoder().decode(certBase64);
            java.io.ByteArrayInputStream bis = new java.io.ByteArrayInputStream(certBytes);
            java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(bis);
            
            certificadosClientes.put(usuario, cert);
            logger.info("Certificado de " + usuario + " almacenado en caché");
        }
    }
    
    private void solicitarCertificadosDeUsuarios(String listaUsuarios) {
        // Parsear lista de usuarios: "Usuarios conectados:\n- Cliente1\n- Cliente2\n..."
        usuariosConectados.clear();
        String[] lineas = listaUsuarios.split("\n");
        for (String linea : lineas) {
            linea = linea.trim();
            if (linea.startsWith("- ")) {
                String usuario = linea.substring(2);
                usuariosConectados.add(usuario);
            }
        }
    }
    
    private void solicitarCertificadosFaltantes(DataOutputStream out) {
        for (String usuario : usuariosConectados) {
            // Saltar nuestro propio usuario
            if (usuario.equals(miCN)) {
                continue;
            }
            
            // Si no tenemos el certificado en caché, solicitarlo
            if (!certificadosClientes.containsKey(usuario)) {
                try {
                    logger.info("Solicitando certificado de " + usuario + " para pre-carga");
                    solicitarCertificado(out, usuario);
                    Thread.sleep(100); // Pequeño delay entre solicitudes
                } catch (Exception e) {
                    logger.warn("No se pudo solicitar certificado de " + usuario);
                }
            }
        }
    }

    private void enviarSobre(DataOutputStream out, String destinatario, String mensaje) throws Exception {
        // Determinar clave pública del destinatario
        PublicKey claveDestinatario;
        
        if (destinatario.equals("SERVIDOR")) {
            // Mensajes al servidor (comandos)
            claveDestinatario = clavePublicaServidor;
        } else {
            // Mensajes a otros clientes - necesitamos su certificado
            X509Certificate certDestinatario = certificadosClientes.get(destinatario);
            
            if (certDestinatario == null) {
                // No tenemos el certificado en caché - solicitarlo al servidor
                logger.info("Solicitando certificado de " + destinatario + " al servidor");
                solicitarCertificado(out, destinatario);
                
                // Esperar un momento para recibir el certificado (simplificado)
                Thread.sleep(500);
                
                certDestinatario = certificadosClientes.get(destinatario);
                if (certDestinatario == null) {
                    throw new Exception("No se pudo obtener certificado de " + destinatario);
                }
            }
            
            claveDestinatario = certDestinatario.getPublicKey();
        }

        SobreDigital sobre = SobreDigital.crearSobre(
            miCN,
            destinatario,
            mensaje,
            miClavePrivada,
            claveDestinatario
        );

        String sobreJson = sobre.toJson();
        byte[] sobreBytes = sobreJson.getBytes("UTF-8");
        out.writeInt(sobreBytes.length);
        out.write(sobreBytes);
        out.flush();
    }
    
    private void solicitarCertificado(DataOutputStream out, String usuario) throws Exception {
        // Crear sobre para solicitar certificado al servidor
        SobreDigital solicitud = SobreDigital.crearSobre(
            miCN,
            "SERVIDOR",
            "GET_CERT:" + usuario,
            miClavePrivada,
            clavePublicaServidor
        );
        
        String sobreJson = solicitud.toJson();
        byte[] sobreBytes = sobreJson.getBytes("UTF-8");
        out.writeInt(sobreBytes.length);
        out.write(sobreBytes);
        out.flush();
    }

    private String extraerCN(String dn) {
        String[] partes = dn.split(",");
        for (String parte : partes) {
            parte = parte.trim();
            if (parte.startsWith("CN=")) {
                return parte.substring(3);
            }
        }
        return dn;
    }
    
    private static String normalizarNombreUsuario(String nombre) {
        if (nombre == null || nombre.isEmpty()) {
            return nombre;
        }
        // Convertir a formato: Primera letra mayúscula, resto minúscula
        // Ejemplo: "cliente2" -> "Cliente2", "CLIENTE2" -> "Cliente2"
        return nombre.substring(0, 1).toUpperCase() + nombre.substring(1).toLowerCase();
    }
}

