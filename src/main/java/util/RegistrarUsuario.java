package util;

import java.io.*;
import java.util.Scanner;

public class RegistrarUsuario {
    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);

        System.out.println("=== REGISTRO DE NUEVO USUARIO ===");
        System.out.println();

        System.out.print("Usuario: ");
        String usuario = scanner.nextLine().trim();

        if (usuario.isEmpty() || usuario.contains(":") || usuario.contains(" ")) {
            System.out.println("Error: El usuario no puede estar vacío, contener ':' o espacios");
            return;
        }

        System.out.print("Contraseña: ");
        String contrasena = scanner.nextLine().trim();

        if (contrasena.isEmpty()) {
            System.out.println("Error: La contraseña no puede estar vacía");
            return;
        }

        // Verificar si el usuario ya existe
        if (usuarioExiste(usuario)) {
            System.out.println("Error: El usuario '" + usuario + "' ya existe");
            return;
        }

        try {
            // Generar hash de la contraseña
            String hash = CryptoUtil.hashSHA256(contrasena);

            // Agregar al archivo usuarios.txt
            agregarUsuarioAlArchivo(usuario, hash);

            System.out.println("Usuario '" + usuario + "' registrado exitosamente!");
            System.out.println("   Hash generado: " + hash);

        } catch (Exception e) {
            System.out.println("Error al registrar usuario: " + e.getMessage());
        }

        scanner.close();
    }

    private static boolean usuarioExiste(String usuario) {
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                RegistrarUsuario.class.getClassLoader().getResourceAsStream("usuarios.txt")))) {
            String linea;
            while ((linea = br.readLine()) != null) {
                if (linea.startsWith(usuario + ":")) {
                    return true;
                }
            }
        } catch (Exception e) {
            // Si hay error al leer, asumimos que no existe
        }
        return false;
    }

    private static void agregarUsuarioAlArchivo(String usuario, String hash) throws IOException {
        // Actualizar el archivo en src/main/resources
        String rutaSrc = "src/main/resources/usuarios.txt";
        File archivoSrc = new File(rutaSrc);
        archivoSrc.getParentFile().mkdirs();

        try (FileWriter fw = new FileWriter(archivoSrc, true);
             BufferedWriter bw = new BufferedWriter(fw);
             PrintWriter pw = new PrintWriter(bw)) {
            pw.println(usuario + ":" + hash);
        }

        // También actualizar el archivo en build/classes para que el servidor lo vea inmediatamente
        String rutaBuild = "build/classes/usuarios.txt";
        File archivoBuild = new File(rutaBuild);
        if (archivoBuild.exists()) {
            try (FileWriter fw = new FileWriter(archivoBuild, true);
                 BufferedWriter bw = new BufferedWriter(fw);
                 PrintWriter pw = new PrintWriter(bw)) {
                pw.println(usuario + ":" + hash);
            }
        }
    }
}
