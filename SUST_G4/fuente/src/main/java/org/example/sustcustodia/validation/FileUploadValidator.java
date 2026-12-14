package org.example.sustcustodia.validation;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

import org.example.sustcustodia.exception.ForensicValidationException;
import org.example.sustcustodia.exception.UnsupportedFileTypeException;
import org.example.sustcustodia.exception.UploadTooLargeException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.multipart.MultipartFile;

@Component
public class FileUploadValidator {

    private static final byte[] PNG_SIGNATURE = {
        (byte) 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a
    };

    private final long maximumBytes;

    public FileUploadValidator(
        @Value("${sust.api.max-upload-size-bytes:10485760}") long maximumBytes
    ) {
        if (maximumBytes < 1) {
            throw new IllegalStateException("SUST_MAX_UPLOAD_SIZE_BYTES debe ser positivo.");
        }
        this.maximumBytes = maximumBytes;
    }

    public String validate(MultipartFile file) throws IOException {
        if (file == null || file.isEmpty()) {
            throw new ForensicValidationException("Debe adjuntar un archivo no vacío.");
        }
        if (file.getSize() > maximumBytes) {
            throw new UploadTooLargeException(maximumBytes);
        }
        if (file.getOriginalFilename() == null || file.getOriginalFilename().isBlank()) {
            throw new ForensicValidationException("El archivo debe tener un nombre original.");
        }

        String declaredType = normalizeContentType(file.getContentType());
        try (InputStream input = file.getInputStream()) {
            boolean matches = switch (declaredType) {
                case "application/pdf" -> hasPrefix(input, "%PDF-".getBytes(StandardCharsets.US_ASCII));
                case "image/png" -> hasPrefix(input, PNG_SIGNATURE);
                case "image/jpeg" -> hasJpegSignature(input);
                case "text/plain" -> isUtf8Text(input);
                default -> false;
            };
            if (!matches) {
                throw new UnsupportedFileTypeException();
            }
        }
        return declaredType;
    }

    private String normalizeContentType(String contentType) {
        if (contentType == null || contentType.isBlank()) {
            throw new UnsupportedFileTypeException();
        }
        try {
            MediaType parsed = MediaType.parseMediaType(contentType);
            return (parsed.getType() + "/" + parsed.getSubtype()).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException exception) {
            throw new UnsupportedFileTypeException();
        }
    }

    private boolean hasPrefix(InputStream input, byte[] expected) throws IOException {
        byte[] actual = input.readNBytes(expected.length);
        return java.util.Arrays.equals(expected, actual);
    }

    private boolean hasJpegSignature(InputStream input) throws IOException {
        byte[] signature = input.readNBytes(3);
        return signature.length == 3
            && (signature[0] & 0xff) == 0xff
            && (signature[1] & 0xff) == 0xd8
            && (signature[2] & 0xff) == 0xff;
    }

    private boolean isUtf8Text(InputStream input) throws IOException {
        var decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT);
        try (Reader reader = new InputStreamReader(input, decoder)) {
            char[] chars = new char[4096];
            int read;
            while ((read = reader.read(chars)) != -1) {
                for (int index = 0; index < read; index++) {
                    if (chars[index] == '\0') {
                        return false;
                    }
                }
            }
            return true;
        } catch (CharacterCodingException exception) {
            return false;
        }
    }
}
