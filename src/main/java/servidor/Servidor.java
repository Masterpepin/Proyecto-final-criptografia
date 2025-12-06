package servidor;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import util.CertificateUtils;

import java.net.ServerSocket;
import java.net.Socket;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Servidor WhatsUp - Sistema de Chat Seguro
 * 
 * El servidor es el punto central que:
 * 1. Acepta conexiones de múltiples clientes
 * 2. Autentica a cada cliente usando certificados X.509 y challenge-response
 * 3. Rutea mensajes cifrados entre clientes
 * 4. Distribuye certificados públicos entre clientes (para comunicación peer-to-peer)
 * 
 * Arquitectura:
 * - Usa un thread pool para manejar múltiples clientes simultáneamente
 * - Cada cliente tiene su propio thread (ClienteHandler)
 * - ConcurrentHashMap para manejar clientes autenticados de forma thread-safe
 */
public class Servidor {
    private static final Logger logger = LogManager.getLogger(Servidor.class);
    private static final int PUERTO = 5000;
    private static X509Certificate certificadoCA;
    private static X509Certificate certificadoServidor;
    private static PrivateKey clavePrivadaServidor;
    // Mapa de clientes autenticados: CN -> ClienteHandler
    private static Map<String, ClienteHandler> clientesAutenticados = new ConcurrentHashMap<>();

    public static void main(String[] args) {
        try {
            // Cargar infraestructura PKI
            certificadoCA = CertificateUtils.loadCertificateFromResource("certs/ca_cert.pem");
            logger.info("Certificado CA cargado: " + certificadoCA.getSubjectX500Principal().getName());

            certificadoServidor = CertificateUtils.loadCertificateFromResource("certs/server_cert.pem");
            logger.info("Certificado del servidor cargado: " + certificadoServidor.getSubjectX500Principal().getName());

            clavePrivadaServidor = CertificateUtils.loadPrivateKeyFromResource("certs/server_key.pem");
            logger.info("Clave privada del servidor cargada");

            // Validar que el certificado del servidor fue emitido por nuestra CA
            CertificateUtils.verifyCertificate(certificadoServidor, certificadoCA);
            logger.info("Certificado del servidor verificado contra CA raíz");

            ExecutorService pool = Executors.newCachedThreadPool();
            // Nota: serverSocket permanece abierto durante toda la ejecución del servidor
            // hasta que el proceso sea terminado (comportamiento esperado)
            ServerSocket serverSocket = new ServerSocket(PUERTO);
            logger.info("Servidor iniciado en puerto " + PUERTO);

            while (true) {
                Socket socket = serverSocket.accept();
                logger.info("Nueva conexión desde " + socket.getRemoteSocketAddress());
                pool.execute(new ClienteHandler(socket, certificadoCA, certificadoServidor, 
                    clavePrivadaServidor, clientesAutenticados));
            }

        } catch (Exception e) {
            logger.error("Error en el servidor: " + e.getMessage(), e);
        }
    }

    public static void registrarClienteAutenticado(String cn, ClienteHandler handler) {
        clientesAutenticados.put(cn, handler);
        logger.info("Cliente autenticado registrado: " + cn);
    }

    public static void desregistrarCliente(String cn) {
        clientesAutenticados.remove(cn);
        logger.info("Cliente desconectado: " + cn);
    }

    public static ClienteHandler obtenerCliente(String cn) {
        return clientesAutenticados.get(cn);
    }

    public static Map<String, ClienteHandler> obtenerClientesAutenticados() {
        return new HashMap<>(clientesAutenticados);
    }
}

