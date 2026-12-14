package org.example.sustcustodia.audit;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;

import org.springframework.stereotype.Component;

@Component
public class ForensicAuditLogWriter {

    private static final int MAX_RECORD_BYTES = 1_048_576;
    private static final Duration HELPER_TIMEOUT = Duration.ofSeconds(30);
    private static final ConcurrentHashMap<Path, ReentrantLock> JVM_LOCKS =
        new ConcurrentHashMap<>();

    private final ForensicAuditProperties properties;

    public ForensicAuditLogWriter(ForensicAuditProperties properties) {
        this.properties = properties;
    }

    public void append(Function<String, String> lineFactory) throws IOException {
        Path logPath = validateLogPath();
        if (isLinux()) {
            appendWithLinuxHelper(logPath, lineFactory);
        } else {
            appendWithJavaLock(logPath, lineFactory);
        }
    }

    public <T> T readLocked(LogReadAction<T> readAction) throws IOException {
        Path logPath = validateLogPath();
        if (isLinux()) {
            return readWithLinuxHelper(logPath, readAction);
        }
        ReentrantLock jvmLock = JVM_LOCKS.computeIfAbsent(logPath, ignored -> new ReentrantLock());
        jvmLock.lock();
        try (FileChannel channel = FileChannel.open(
                 logPath,
                 StandardOpenOption.READ,
                 LinkOption.NOFOLLOW_LINKS
             );
             BufferedReader reader = new BufferedReader(
                 java.nio.channels.Channels.newReader(channel, utf8Decoder(), -1)
             )) {
            return readAction.read(reader);
        } finally {
            jvmLock.unlock();
        }
    }

    private <T> T readWithLinuxHelper(Path logPath, LogReadAction<T> readAction)
        throws IOException {
        Process process = startHelper("--verify", logPath);
        try {
            InputStream rawOutput = process.getInputStream();
            if (!"READY".equals(readHeader(rawOutput))) {
                throw helperFailure(process);
            }
            T result;
            try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(rawOutput, utf8Decoder())
            )) {
                result = readAction.read(reader);
            }
            if (!process.waitFor(HELPER_TIMEOUT.toSeconds(), TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new IOException("El auxiliar Linux excedió el tiempo de verificación.");
            }
            if (process.exitValue() != 0) {
                throw helperFailure(process);
            }
            return result;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            process.destroyForcibly();
            throw new IOException("Se interrumpió la verificación del registro forense.", exception);
        } catch (RuntimeException | IOException failure) {
            process.destroyForcibly();
            throw failure;
        } finally {
            if (process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }

    private Process startHelper(String mode, Path logPath) throws IOException {
        Path helperPath = properties.helperPath().toAbsolutePath().normalize();
        if (FilesSupport.isSymbolicLink(helperPath)
            || !FilesSupport.isRegularFile(helperPath)
            || !FilesSupport.isExecutable(helperPath)) {
            throw new IOException("El auxiliar Linux no está instalado o no es ejecutable.");
        }
        ProcessBuilder builder = new ProcessBuilder(
            helperPath.toString(),
            mode,
            logPath.toString()
        );
        builder.environment().clear();
        builder.environment().put("LC_ALL", "C");
        return builder.start();
    }

    private void appendWithLinuxHelper(Path logPath, Function<String, String> lineFactory)
        throws IOException {
        Process process = startHelper("--append", logPath);
        try {
            String previousLine;
            try (BufferedReader output = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8)
            )) {
                previousLine = output.readLine();
            }
            if (previousLine == null) {
                throw helperFailure(process);
            }

            String line = validateLine(lineFactory.apply(previousLine));
            try (OutputStream input = process.getOutputStream()) {
                input.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                input.flush();
            }
            if (!process.waitFor(HELPER_TIMEOUT.toSeconds(), TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new IOException("El auxiliar Linux excedió el tiempo de escritura.");
            }
            if (process.exitValue() != 0) {
                throw helperFailure(process);
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            process.destroyForcibly();
            throw new IOException("Se interrumpió la escritura del registro forense.", exception);
        } catch (RuntimeException | IOException failure) {
            process.destroyForcibly();
            throw failure;
        } finally {
            if (process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }

    private IOException helperFailure(Process process) throws IOException {
        if (process.isAlive()) {
            process.destroyForcibly();
        }
        process.getErrorStream().readNBytes(4096);
        return new IOException("El auxiliar Linux no pudo completar el append.");
    }

    private String readHeader(InputStream input) throws IOException {
        StringBuilder header = new StringBuilder();
        int next;
        while ((next = input.read()) != -1 && next != '\n') {
            if (header.length() >= 16) {
                throw new IOException("El auxiliar Linux devolvió un encabezado inválido.");
            }
            header.append((char) next);
        }
        if (next != '\n') {
            return null;
        }
        return header.toString();
    }

    private CharsetDecoder utf8Decoder() {
        return StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT);
    }

    private void appendWithJavaLock(Path logPath, Function<String, String> lineFactory)
        throws IOException {
        ReentrantLock jvmLock = JVM_LOCKS.computeIfAbsent(logPath, ignored -> new ReentrantLock());
        jvmLock.lock();
        try {
            try (FileChannel channel = FileChannel.open(
                logPath,
                StandardOpenOption.READ,
                StandardOpenOption.WRITE,
                LinkOption.NOFOLLOW_LINKS
            )) {
                String previousLine = readLastLine(channel);
                String line = validateLine(lineFactory.apply(previousLine));
                ByteBuffer bytes = ByteBuffer.wrap((line + "\n").getBytes(StandardCharsets.UTF_8));
                channel.position(channel.size());
                while (bytes.hasRemaining()) {
                    channel.write(bytes);
                }
                channel.force(true);
            }
        } finally {
            jvmLock.unlock();
        }
    }

    private String readLastLine(FileChannel channel) throws IOException {
        long size = channel.size();
        if (size == 0) {
            return "";
        }
        if (readByte(channel, size - 1) != '\n') {
            throw new IOException("El registro termina en una línea incompleta.");
        }

        long lineEnd = size - 1;
        long lineStart = 0;
        for (long position = lineEnd - 1; position >= 0; position--) {
            if (readByte(channel, position) == '\n') {
                lineStart = position + 1;
                break;
            }
        }
        long lineLength = lineEnd - lineStart;
        if (lineLength <= 0 || lineLength > MAX_RECORD_BYTES) {
            throw new IOException("La última línea del registro está vacía o excede el límite.");
        }
        ByteBuffer bytes = ByteBuffer.allocate((int) lineLength);
        long position = lineStart;
        while (bytes.hasRemaining()) {
            int count = channel.read(bytes, position);
            if (count < 0) {
                throw new IOException("No se pudo leer la última línea del registro.");
            }
            position += count;
        }
        return new String(bytes.array(), StandardCharsets.UTF_8);
    }

    private byte readByte(FileChannel channel, long position) throws IOException {
        ByteBuffer byteBuffer = ByteBuffer.allocate(1);
        if (channel.read(byteBuffer, position) != 1) {
            throw new IOException("No se pudo inspeccionar el final del registro.");
        }
        return byteBuffer.array()[0];
    }

    private String validateLine(String line) throws IOException {
        byte[] encoded = line.getBytes(StandardCharsets.UTF_8);
        if (line.isBlank()
            || line.indexOf('\n') >= 0
            || line.indexOf('\r') >= 0
            || encoded.length > MAX_RECORD_BYTES) {
            throw new IOException("El registro generado no es una única línea JSON válida.");
        }
        return line;
    }

    private Path validateLogPath() throws IOException {
        Path path = properties.logPath().toAbsolutePath().normalize();
        Path root = path.getRoot();
        Path current = root;
        for (Path component : path) {
            current = current.resolve(component);
            if (FilesSupport.isSymbolicLink(current)) {
                throw new IOException("La ruta del registro contiene un enlace simbólico.");
            }
        }
        if (!FilesSupport.isRegularFile(path)) {
            throw new IOException("El archivo de registro no existe o no es un archivo regular.");
        }
        return path;
    }

    private boolean isLinux() {
        return System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("linux");
    }

    private static final class FilesSupport {
        private static boolean isSymbolicLink(Path path) {
            return java.nio.file.Files.isSymbolicLink(path);
        }

        private static boolean isRegularFile(Path path) {
            return java.nio.file.Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS);
        }

        private static boolean isExecutable(Path path) {
            return java.nio.file.Files.isExecutable(path);
        }
    }

    @FunctionalInterface
    public interface LogReadAction<T> {
        T read(BufferedReader reader) throws IOException;
    }
}
