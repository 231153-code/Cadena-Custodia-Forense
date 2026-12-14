package org.example.sustcustodia.storage;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.UUID;

import org.example.sustcustodia.exception.EvidenceStorageException;
import org.springframework.stereotype.Component;

@Component
public final class LocalEvidenceFileStorage implements EvidenceFileStorage {

    private final Path root;

    public LocalEvidenceFileStorage(EvidenceStorageProperties properties) {
        this.root = properties.root().toAbsolutePath().normalize();
    }

    @Override
    public StoredEvidenceFile store(String storageKey, InputStream content) {
        Path target = resolveStorageKey(storageKey);
        long size = 0;
        try {
            Files.createDirectories(root);
            MessageDigest messageDigest = newSha256Digest();
            try (InputStream source = new DigestInputStream(content, messageDigest);
                 FileChannel channel = FileChannel.open(
                     target,
                     StandardOpenOption.CREATE_NEW,
                     StandardOpenOption.WRITE,
                     LinkOption.NOFOLLOW_LINKS
                 )) {
                byte[] bytes = new byte[8192];
                int read;
                while ((read = source.read(bytes)) != -1) {
                    if (Long.MAX_VALUE - size < read) {
                        throw new IOException("El archivo excede el tamaño representable");
                    }
                    size += read;
                    ByteBuffer buffer = ByteBuffer.wrap(bytes, 0, read);
                    while (buffer.hasRemaining()) {
                        channel.write(buffer);
                    }
                }
                channel.force(true);
            }
            return new StoredEvidenceFile(
                storageKey,
                size,
                HexFormat.of().formatHex(messageDigest.digest())
            );
        } catch (IOException exception) {
            deletePartialFile(target, exception);
            throw new EvidenceStorageException("No se pudo almacenar la evidencia", exception);
        } catch (RuntimeException exception) {
            deletePartialFile(target, exception);
            if (exception instanceof EvidenceStorageException storageException) {
                throw storageException;
            }
            throw new EvidenceStorageException("No se pudo almacenar la evidencia", exception);
        }
    }

    @Override
    public InputStream open(String storageKey) throws IOException {
        Path target = resolveStorageKey(storageKey);
        if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("El archivo de evidencia no existe o no es regular");
        }
        FileChannel channel = FileChannel.open(
            target,
            StandardOpenOption.READ,
            LinkOption.NOFOLLOW_LINKS
        );
        return java.nio.channels.Channels.newInputStream(channel);
    }

    @Override
    public FileDigest digest(String storageKey) throws IOException {
        Path target = resolveStorageKey(storageKey);
        if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("El archivo de evidencia no existe o no es regular");
        }

        MessageDigest messageDigest = newSha256Digest();
        long size = 0;
        try (FileChannel channel = FileChannel.open(
                 target,
                 StandardOpenOption.READ,
                 LinkOption.NOFOLLOW_LINKS
             );
             InputStream source = new DigestInputStream(
                 java.nio.channels.Channels.newInputStream(channel),
                 messageDigest
             )) {
            byte[] bytes = new byte[8192];
            int read;
            while ((read = source.read(bytes)) != -1) {
                if (Long.MAX_VALUE - size < read) {
                    throw new IOException("El archivo excede el tamaño representable");
                }
                size += read;
            }
        }
        return new FileDigest(size, HexFormat.of().formatHex(messageDigest.digest()));
    }

    @Override
    public void delete(String storageKey) throws IOException {
        Files.deleteIfExists(resolveStorageKey(storageKey));
    }

    private Path resolveStorageKey(String storageKey) {
        try {
            UUID uuid = UUID.fromString(storageKey);
            if (!uuid.toString().equals(storageKey)) {
                throw new IllegalArgumentException("La clave debe ser un UUID canónico");
            }
        } catch (IllegalArgumentException exception) {
            throw new EvidenceStorageException("Storage key inválido", exception);
        }

        Path target = root.resolve(storageKey).normalize();
        if (!target.startsWith(root) || target.equals(root)) {
            throw new EvidenceStorageException("Storage key fuera del almacenamiento configurado");
        }
        return target;
    }

    private MessageDigest newSha256Digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException exception) {
            throw new EvidenceStorageException("SHA-256 no está disponible en esta JVM", exception);
        }
    }

    private void deletePartialFile(Path target, Throwable originalFailure) {
        try {
            Files.deleteIfExists(target);
        } catch (IOException | SecurityException cleanupFailure) {
            originalFailure.addSuppressed(cleanupFailure);
        }
    }
}
