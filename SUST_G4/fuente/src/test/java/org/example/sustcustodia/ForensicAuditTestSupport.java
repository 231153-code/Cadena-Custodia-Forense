package org.example.sustcustodia;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Set;
import java.util.concurrent.TimeUnit;

final class ForensicAuditTestSupport {

    private ForensicAuditTestSupport() {
    }

    static void createLogFile(Path path) throws IOException {
        Files.createFile(path);
        if (isLinux()) {
            Files.setPosixFilePermissions(path, Set.of(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE
            ));
        }
    }

    static Path compileHelper(Path directory) throws IOException {
        Path output = directory.resolve("append-audit-log");
        if (!isLinux()) {
            return output;
        }
        Path source = Path.of("src", "main", "native", "append-audit-log.c")
            .toAbsolutePath()
            .normalize();
        Process process = new ProcessBuilder(
            "cc",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-D_FORTIFY_SOURCE=2",
            source.toString(),
            "-o",
            output.toString()
        ).redirectErrorStream(true).start();
        byte[] compilerOutput = process.getInputStream().readAllBytes();
        try {
            if (!process.waitFor(30, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new IOException("Compilación del auxiliar de prueba agotó el tiempo.");
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IOException("Se interrumpió la compilación del auxiliar de prueba.", exception);
        }
        if (process.exitValue() != 0) {
            throw new IOException("No se pudo compilar el auxiliar Linux: "
                + new String(compilerOutput, java.nio.charset.StandardCharsets.UTF_8));
        }
        return output;
    }

    private static boolean isLinux() {
        return System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("linux");
    }
}
