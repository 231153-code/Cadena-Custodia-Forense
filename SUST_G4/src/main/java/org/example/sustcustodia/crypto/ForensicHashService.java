package org.example.sustcustodia.crypto;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.Normalizer;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.erdtman.jcs.JsonCanonicalizer;
import org.example.sustcustodia.exception.ForensicHashException;
import org.example.sustcustodia.exception.ForensicValidationException;
import org.springframework.stereotype.Component;

@Component
public final class ForensicHashService {

    private static final String HASH_ALGORITHM = "SHA-256";
    private static final String INITIAL_DOMAIN = "SUST-CC/INITIAL-CHAIN/v1";
    private static final String EVENT_DOMAIN = "SUST-CC/CUSTODY-EVENT/v1";
    private static final String AUDIT_DOMAIN = "SUST-CC/FORENSIC-AUDIT/v1";
    private static final Pattern SHA_256_HEX = Pattern.compile("[0-9a-f]{64}");

    private final ObjectMapper objectMapper;

    public ForensicHashService(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public String initialChainHash(String evidenceId, String contentHash) {
        requireSha256(contentHash, "contentHash");
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("canonicalVersion", 1);
        fields.put("evidenceId", evidenceId);
        fields.put("hashAlgorithm", HASH_ALGORITHM);
        fields.put("contentHash", contentHash);
        return hashCanonicalObject(INITIAL_DOMAIN, fields);
    }

    public String custodyEventHash(CustodyEventHashInput event) {
        if (event.canonicalVersion() != 1) {
            throw new ForensicValidationException("Versión canónica de evento no soportada");
        }
        if (event.sequence() < 1) {
            throw new ForensicValidationException("La secuencia del evento debe ser positiva");
        }
        requireSha256(event.contentHash(), "contentHash");
        requireSha256(event.previousEventHash(), "previousEventHash");

        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("canonicalVersion", event.canonicalVersion());
        fields.put("eventId", event.eventId());
        fields.put("evidenceId", event.evidenceId());
        fields.put("contentHash", event.contentHash());
        fields.put("hashAlgorithm", HASH_ALGORITHM);
        fields.put("sequence", Long.toString(event.sequence()));
        fields.put("action", event.action());
        fields.put("reason", event.reason());
        fields.put("deliveredByUserId", event.deliveredByUserId());
        fields.put("deliveredByNameSnapshot", event.deliveredByNameSnapshot());
        fields.put("receivedByUserId", event.receivedByUserId());
        fields.put("receivedByNameSnapshot", event.receivedByNameSnapshot());
        fields.put("recordedByUserId", event.recordedByUserId());
        fields.put("occurredAt", event.occurredAt());
        fields.put("recordedAt", event.recordedAt());
        fields.put("previousEventHash", event.previousEventHash());
        return hashCanonicalObject(EVENT_DOMAIN, fields);
    }

    public String forensicAuditRecordHash(Map<String, Object> fields) {
        return hashCanonicalObject(AUDIT_DOMAIN, fields);
    }

    public String canonicalJson(Map<String, Object> fields) {
        validateNfc(fields);
        try {
            String json = objectMapper.writeValueAsString(fields);
            return new JsonCanonicalizer(json.getBytes(StandardCharsets.UTF_8)).getEncodedString();
        } catch (IOException exception) {
            throw new ForensicHashException("No se pudo canonicalizar JSON RFC 8785", exception);
        }
    }

    String canonicalizeJson(String json) {
        try {
            return new JsonCanonicalizer(json.getBytes(StandardCharsets.UTF_8)).getEncodedString();
        } catch (IOException exception) {
            throw new ForensicHashException("No se pudo canonicalizar JSON RFC 8785", exception);
        }
    }

    String hashCanonicalObject(String domain, Map<String, Object> fields) {
        try {
            MessageDigest digest = MessageDigest.getInstance(HASH_ALGORITHM);
            digest.update(domain.getBytes(StandardCharsets.US_ASCII));
            digest.update((byte) 0);
            digest.update(canonicalJson(fields).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException exception) {
            throw new ForensicHashException("No se pudo calcular SHA-256 canónico", exception);
        }
    }

    private void validateNfc(Map<String, Object> fields) {
        for (Map.Entry<String, Object> field : fields.entrySet()) {
            requireNfc(field.getKey());
            if (field.getValue() instanceof String value) {
                requireNfc(value);
            }
        }
    }

    private void requireNfc(String value) {
        if (value != null && !Normalizer.isNormalized(value, Normalizer.Form.NFC)) {
            throw new ForensicValidationException("Los valores de texto deben estar normalizados en NFC");
        }
    }

    private void requireSha256(String value, String fieldName) {
        if (value == null || !SHA_256_HEX.matcher(value).matches()) {
            throw new ForensicValidationException(fieldName + " debe ser SHA-256 hexadecimal minúsculo");
        }
    }
}
