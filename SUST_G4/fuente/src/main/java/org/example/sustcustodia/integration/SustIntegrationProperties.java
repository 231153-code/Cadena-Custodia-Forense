package org.example.sustcustodia.integration;

import java.net.URI;
import java.time.Duration;
import java.util.Locale;
import java.util.Set;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "sust.integration")
public class SustIntegrationProperties {

    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "::1");

    private String baseUrl;
    private String apiKey;
    private Duration connectTimeout = Duration.ofSeconds(3);
    private Duration readTimeout = Duration.ofSeconds(10);

    public String getBaseUrl() {
        return baseUrl;
    }

    public void setBaseUrl(String baseUrl) {
        this.baseUrl = baseUrl;
    }

    public String getApiKey() {
        return apiKey;
    }

    public void setApiKey(String apiKey) {
        this.apiKey = apiKey;
    }

    public Duration getConnectTimeout() {
        return connectTimeout;
    }

    public void setConnectTimeout(Duration connectTimeout) {
        this.connectTimeout = connectTimeout;
    }

    public Duration getReadTimeout() {
        return readTimeout;
    }

    public void setReadTimeout(Duration readTimeout) {
        this.readTimeout = readTimeout;
    }

    public URI validatedBaseUri() {
        if (baseUrl == null || baseUrl.isBlank()) {
            throw new IllegalStateException("SUST_API_BASE_URL es obligatorio.");
        }
        URI uri;
        try {
            uri = URI.create(baseUrl.trim());
        } catch (IllegalArgumentException exception) {
            throw new IllegalStateException("SUST_API_BASE_URL no es una URL válida.", exception);
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        boolean localHttp = "http".equals(scheme) && LOOPBACK_HOSTS.contains(host);
        if (!"https".equals(scheme) && !localHttp
            || host.isBlank()
            || uri.getRawUserInfo() != null
            || uri.getRawQuery() != null
            || uri.getRawFragment() != null
            || (uri.getRawPath() != null && !uri.getRawPath().isEmpty() && !"/".equals(uri.getRawPath()))) {
            throw new IllegalStateException(
                "SUST_API_BASE_URL debe usar HTTPS y no incluir credenciales, ruta, consulta o fragmento."
            );
        }
        validateTimeout(connectTimeout, "SUST_API_CONNECT_TIMEOUT");
        validateTimeout(readTimeout, "SUST_API_READ_TIMEOUT");
        String normalized = uri.toString();
        if (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        return URI.create(normalized);
    }

    public String requiredApiKey() {
        if (apiKey == null || apiKey.isBlank() || apiKey.contains("\r") || apiKey.contains("\n")) {
            throw new SustIntegrationException(
                503,
                "La integración con SUST no está configurada.",
                false
            );
        }
        return apiKey;
    }

    private void validateTimeout(Duration timeout, String settingName) {
        if (timeout == null || timeout.isZero() || timeout.isNegative()) {
            throw new IllegalStateException(settingName + " debe ser una duración positiva.");
        }
    }
}
