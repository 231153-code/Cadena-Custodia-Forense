package org.example.sustcustodia.integration;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import org.springframework.stereotype.Component;

@Component
public class SustJsonSanitizer {

    private final com.fasterxml.jackson.databind.ObjectMapper objectMapper;

    public SustJsonSanitizer(com.fasterxml.jackson.databind.ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public JsonNode sanitize(JsonNode value, String apiKey, boolean omitIdTracking) {
        if (value == null || value.isNull()) {
            return value == null ? null : value.deepCopy();
        }
        if (value.isObject()) {
            ObjectNode sanitized = objectMapper.createObjectNode();
            value.fields().forEachRemaining(field -> {
                String normalizedName = field.getKey().replaceAll("[^A-Za-z0-9]", "")
                    .toLowerCase(java.util.Locale.ROOT);
                if (isSensitiveField(normalizedName)
                    || (omitIdTracking && "idtracking".equals(normalizedName))) {
                    return;
                }
                sanitized.set(field.getKey(), sanitize(field.getValue(), apiKey, omitIdTracking));
            });
            return sanitized;
        }
        if (value.isArray()) {
            ArrayNode sanitized = objectMapper.createArrayNode();
            value.forEach(item -> sanitized.add(sanitize(item, apiKey, omitIdTracking)));
            return sanitized;
        }
        if (value.isTextual() && apiKey != null && !apiKey.isEmpty()) {
            String text = value.textValue();
            return text.contains(apiKey)
                ? TextNode.valueOf(text.replace(apiKey, "[REDACTED]"))
                : value;
        }
        return value.deepCopy();
    }

    private boolean isSensitiveField(String normalizedName) {
        return normalizedName.contains("apikey")
            || normalizedName.contains("authorization")
            || normalizedName.contains("password")
            || normalizedName.contains("secret")
            || normalizedName.contains("token")
            || normalizedName.contains("credential");
    }
}
