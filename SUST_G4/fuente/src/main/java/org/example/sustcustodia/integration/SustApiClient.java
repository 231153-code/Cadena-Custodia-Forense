package org.example.sustcustodia.integration;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClient;

@Component
public class SustApiClient {

    private static final String API_KEY_HEADER = "X-API-Key";
    private static final int MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

    private final RestClient restClient;
    private final SustIntegrationProperties properties;

    public SustApiClient(RestClient sustRestClient, SustIntegrationProperties properties) {
        this.restClient = sustRestClient;
        this.properties = properties;
    }

    public RemoteResponse getConfiguration() {
        return execute(restClient.get()
            .uri("/api/v1/configuracion")
            .header(API_KEY_HEADER, properties.requiredApiKey()));
    }

    public RemoteResponse getTracking(String publicCode) {
        return execute(restClient.get()
            .uri("/api/v1/seguimientos/{code}", publicCode)
            .header(API_KEY_HEADER, properties.requiredApiKey()));
    }

    public RemoteResponse createTracking(String payload, String idempotencyKey) {
        return execute(restClient.post()
            .uri("/api/v1/seguimientos")
            .header(API_KEY_HEADER, properties.requiredApiKey())
            .header("Idempotency-Key", idempotencyKey)
            .header(HttpHeaders.CONTENT_TYPE, "application/json")
            .body(payload));
    }

    public RemoteResponse recordEvent(UUID sustTrackingId, String payload, String idempotencyKey) {
        return execute(restClient.post()
            .uri("/api/v1/seguimientos/{idTracking}/eventos", sustTrackingId)
            .header(API_KEY_HEADER, properties.requiredApiKey())
            .header("Idempotency-Key", idempotencyKey)
            .header(HttpHeaders.CONTENT_TYPE, "application/json")
            .body(payload));
    }

    private RemoteResponse execute(RestClient.RequestHeadersSpec<?> request) {
        try {
            return request.exchange((clientRequest, clientResponse) -> {
                int status = clientResponse.getStatusCode().value();
                byte[] body = clientResponse.getBody().readNBytes(MAX_RESPONSE_BYTES + 1);
                if (body.length > MAX_RESPONSE_BYTES) {
                    throw new SustIntegrationException(
                        502,
                        "La respuesta de SUST excede el tamaño permitido.",
                        true,
                        status
                    );
                }
                return new RemoteResponse(status, new String(body, StandardCharsets.UTF_8));
            });
        } catch (ResourceAccessException exception) {
            throw new SustIntegrationException(
                504,
                "No se obtuvo respuesta de SUST dentro del tiempo configurado.",
                true,
                exception
            );
        } catch (RestClientException exception) {
            throw new SustIntegrationException(
                502,
                "La respuesta de SUST no pudo procesarse.",
                true,
                exception
            );
        }
    }

    public record RemoteResponse(int httpStatus, String body) {
        public boolean successful() {
            return httpStatus >= 200 && httpStatus < 300;
        }
    }
}
