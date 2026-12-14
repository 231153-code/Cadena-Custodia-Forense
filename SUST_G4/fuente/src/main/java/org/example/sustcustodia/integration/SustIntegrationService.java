package org.example.sustcustodia.integration;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.NullNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.erdtman.jcs.JsonCanonicalizer;
import org.example.sustcustodia.evidence.EvidenceQueryService;
import org.example.sustcustodia.exception.AuthorizationException;
import org.example.sustcustodia.exception.ForensicValidationException;
import org.example.sustcustodia.persistence.UserAccessRepository;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class SustIntegrationService {

    private static final int MAX_STORED_RESPONSE_CHARS = 16_384;
    private static final List<String> READ_ROLES = List.of("ADMINISTRADOR", "REGISTRADOR", "AUDITOR");
    private static final List<String> WRITE_LINK_ROLES = List.of("ADMINISTRADOR", "REGISTRADOR");

    private final SustApiClient apiClient;
    private final SustIntegrationProperties properties;
    private final SustOperationRepository operationRepository;
    private final SustTrackingRepository trackingRepository;
    private final SustTrackingIntegrityRepository integrityRepository;
    private final UserAccessRepository userAccessRepository;
    private final EvidenceQueryService evidenceQueryService;
    private final SustJsonSanitizer sanitizer;
    private final ObjectMapper objectMapper;

    public SustIntegrationService(
        SustApiClient apiClient,
        SustIntegrationProperties properties,
        SustOperationRepository operationRepository,
        SustTrackingRepository trackingRepository,
        SustTrackingIntegrityRepository integrityRepository,
        UserAccessRepository userAccessRepository,
        EvidenceQueryService evidenceQueryService,
        SustJsonSanitizer sanitizer,
        ObjectMapper objectMapper
    ) {
        this.apiClient = apiClient;
        this.properties = properties;
        this.operationRepository = operationRepository;
        this.trackingRepository = trackingRepository;
        this.integrityRepository = integrityRepository;
        this.userAccessRepository = userAccessRepository;
        this.evidenceQueryService = evidenceQueryService;
        this.sanitizer = sanitizer;
        this.objectMapper = objectMapper;
    }

    public SustQueryResponse queryConfiguration(String actorId) {
        requireRole(actorId, READ_ROLES, "consultar la configuración de SUST");
        String operationId = operationRepository.createRead(
            "GET_CONFIGURACION",
            null,
            actorId,
            now()
        );
        try {
            SustApiClient.RemoteResponse response = apiClient.getConfiguration();
            JsonNode result = parseSuccessfulJson(response, false, false);
            JsonNode safeResult = sanitizer.sanitize(result, properties.getApiKey(), false);
            operationRepository.finish(
                operationId,
                "SUCCEEDED",
                response.httpStatus(),
                "{\"result\":\"received\"}",
                now()
            );
            return new SustQueryResponse(operationId, safeResult);
        } catch (SustIntegrationException exception) {
            finishFailedRead(operationId, exception);
            throw exception;
        }
    }

    public SustQueryResponse queryTracking(String publicCode, String actorId) {
        requireRole(actorId, READ_ROLES, "consultar seguimientos de SUST");
        validatePublicCode(publicCode);
        String operationId = operationRepository.createRead(
            "GET_SEGUIMIENTO",
            publicCode,
            actorId,
            now()
        );
        try {
            SustApiClient.RemoteResponse response = apiClient.getTracking(publicCode);
            JsonNode result = parseSuccessfulJson(response, true, false);
            JsonNode history = result.path("history");
            if (!history.isArray()) {
                throw new SustIntegrationException(
                    502,
                    "SUST devolvió un historial con formato inválido.",
                    true,
                    response.httpStatus()
                );
            }

            // La huella se calcula sobre el historial original, antes de sanitizar.
            String observedAt = now();
            String historyHash = canonicalHistoryHash(history);
            JsonNode safeResult = sanitizer.sanitize(result, properties.getApiKey(), true);
            SustTrackingRecord tracking = trackingRepository.recordConsultation(publicCode, observedAt);
            operationRepository.associateTracking(operationId, tracking.localTrackingId());
            integrityRepository.recordIfChanged(
                tracking.localTrackingId(),
                operationId,
                historyHash,
                history.size(),
                observedAt
            );
            operationRepository.finish(
                operationId,
                "SUCCEEDED",
                response.httpStatus(),
                "{\"result\":\"tracking consulted\"}",
                now()
            );
            return new SustQueryResponse(operationId, safeResult);
        } catch (SustIntegrationException exception) {
            finishFailedRead(operationId, exception);
            throw exception;
        }
    }

    @Transactional
    public SustLinkStatusResponse linkEvidence(
        String publicCode,
        List<UUID> evidenceIds,
        String actorId
    ) {
        requireRole(actorId, WRITE_LINK_ROLES, "vincular evidencias con seguimientos");
        validatePublicCode(publicCode);
        if (evidenceIds == null || evidenceIds.isEmpty() || evidenceIds.size() > 100) {
            throw new ForensicValidationException("Debe indicar entre 1 y 100 evidencias.");
        }
        Set<UUID> distinctEvidenceIds = new LinkedHashSet<>(evidenceIds);
        if (distinctEvidenceIds.size() != evidenceIds.size()) {
            throw new ForensicValidationException("No se permiten evidencias duplicadas en la solicitud.");
        }

        SustTrackingRecord tracking = trackingRepository.findByPublicCode(publicCode)
            .orElseThrow(() -> new SustIntegrationException(
                404,
                "Primero debe consultar el seguimiento en SUST.",
                false
            ));

        String linkedAt = now();
        for (UUID evidenceId : distinctEvidenceIds) {
            evidenceQueryService.get(evidenceId.toString(), actorId);
            trackingRepository.linkEvidence(
                evidenceId.toString(),
                tracking.localTrackingId(),
                actorId,
                linkedAt
            );
        }
        return linkStatus(tracking, actorId);
    }

    public SustLinkStatusResponse getLinkStatus(String publicCode, String actorId) {
        requireRole(actorId, READ_ROLES, "consultar la vinculación local");
        validatePublicCode(publicCode);
        SustTrackingRecord tracking = trackingRepository.findByPublicCode(publicCode)
            .orElseThrow(() -> new SustIntegrationException(
                404,
                "No existe una consulta local para este código de seguimiento.",
                false
            ));
        return linkStatus(tracking, actorId);
    }

    public SustLinkStatusResponse assignKnownTrackingId(
        String publicCode,
        UUID idTracking,
        String actorId
    ) {
        requireAdministrator(actorId);
        validatePublicCode(publicCode);
        if (idTracking == null) {
            throw new ForensicValidationException("idTracking es obligatorio.");
        }
        SustTrackingRecord tracking = trackingRepository.findByPublicCode(publicCode)
            .orElseThrow(() -> new SustIntegrationException(
                404,
                "Primero debe consultar el seguimiento en SUST.",
                false
            ));
        String normalizedUuid = idTracking.toString();
        try {
            if (!trackingRepository.assignSustTrackingUuid(tracking.localTrackingId(), normalizedUuid)) {
                throw new SustIntegrationException(
                    409,
                    "El seguimiento ya tiene asignado un idTracking distinto.",
                    false
                );
            }
        } catch (DataIntegrityViolationException exception) {
            throw new SustIntegrationException(
                409,
                "Ese idTracking ya está asociado a otro seguimiento local.",
                false
            );
        }
        return linkStatus(
            trackingRepository.findByPublicCode(publicCode).orElseThrow(),
            actorId
        );
    }

    public SustOperationResponse createTracking(
        JsonNode payload,
        String idempotencyKey,
        String actorId
    ) {
        requireAdministrator(actorId);
        CanonicalPayload canonicalPayload = canonicalPayload(payload);
        WriteOperation operation = getOrCreateWriteOperation(
            "POST_SEGUIMIENTO",
            null,
            null,
            idempotencyKey,
            canonicalPayload,
            actorId
        );
        if (operation.replay()) {
            return operationResponse(operation.record(), true);
        }

        try {
            SustApiClient.RemoteResponse response = apiClient.createTracking(
                canonicalPayload.json(),
                idempotencyKey
            );
            JsonNode result = parseSuccessfulJson(response, false, true);
            JsonNode safeResult = sanitizer.sanitize(result, properties.getApiKey(), false);
            String summary = boundedJson(safeResult);
            operationRepository.finish(
                operation.record().operationId(),
                "SUCCEEDED",
                response.httpStatus(),
                summary,
                now()
            );
            return response(operation.record().operationId(), "POST_SEGUIMIENTO", "SUCCEEDED",
                response.httpStatus(), now(), false, safeResult);
        } catch (SustIntegrationException exception) {
            finishFailedWrite(operation.record().operationId(), exception);
            throw exception;
        }
    }

    public SustOperationResponse recordEvent(
        String publicCode,
        JsonNode payload,
        String idempotencyKey,
        String actorId
    ) {
        requireAdministrator(actorId);
        validatePublicCode(publicCode);
        SustTrackingRecord tracking = trackingRepository.findByPublicCode(publicCode)
            .orElseThrow(() -> new SustIntegrationException(
                404,
                "Primero debe consultar el seguimiento en SUST.",
                false
            ));
        if (tracking.sustTrackingUuid() == null) {
            throw new SustIntegrationException(
                409,
                "No se puede registrar un evento remoto: el idTracking interno de SUST no está disponible.",
                false
            );
        }
        UUID idTracking = parseStoredTrackingUuid(tracking.sustTrackingUuid());
        CanonicalPayload canonicalPayload = canonicalPayload(payload);
        WriteOperation operation = getOrCreateWriteOperation(
            "POST_EVENTO",
            tracking.localTrackingId(),
            publicCode,
            idempotencyKey,
            canonicalPayload,
            actorId
        );
        if (operation.replay()) {
            return operationResponse(operation.record(), true);
        }

        try {
            SustApiClient.RemoteResponse response = apiClient.recordEvent(
                idTracking,
                canonicalPayload.json(),
                idempotencyKey
            );
            JsonNode result = parseSuccessfulJson(response, false, true);
            JsonNode safeResult = sanitizer.sanitize(result, properties.getApiKey(), false);
            operationRepository.finish(
                operation.record().operationId(),
                "SUCCEEDED",
                response.httpStatus(),
                boundedJson(safeResult),
                now()
            );
            return response(operation.record().operationId(), "POST_EVENTO", "SUCCEEDED",
                response.httpStatus(), now(), false, safeResult);
        } catch (SustIntegrationException exception) {
            finishFailedWrite(operation.record().operationId(), exception);
            throw exception;
        }
    }

    public SustOperationResponse getOperation(String operationId, String actorId) {
        Set<String> roles = userAccessRepository.activeRoles(actorId);
        if (!roles.contains("ADMINISTRADOR")
            && !roles.contains("AUDITOR")
            && !roles.contains("REGISTRADOR")) {
            throw new AuthorizationException("No tiene permiso para consultar operaciones de SUST.");
        }
        SustOperationRecord operation = operationRepository.findById(operationId)
            .orElseThrow(() -> new SustIntegrationException(404, "Operación no encontrada.", false));
        if (!roles.contains("ADMINISTRADOR")
            && !roles.contains("AUDITOR")
            && !actorId.equals(operation.requestedByUserId())) {
            throw new AuthorizationException("Solo puede consultar sus propias operaciones.");
        }
        return operationResponse(operation, false);
    }

    private SustLinkStatusResponse linkStatus(SustTrackingRecord tracking, String actorId) {
        List<String> visibleEvidenceIds = new ArrayList<>();
        for (String evidenceId : trackingRepository.findLinkedEvidenceIds(tracking.localTrackingId())) {
            try {
                evidenceQueryService.get(evidenceId, actorId);
                visibleEvidenceIds.add(evidenceId);
            } catch (AccessDeniedException ignored) {
                continue;
            }
        }
        return new SustLinkStatusResponse(
            tracking.publicCode(),
            tracking.sustTrackingUuid() != null,
            tracking.lastConsultedAt(),
            visibleEvidenceIds
        );
    }

    private WriteOperation getOrCreateWriteOperation(
        String operationType,
        String localTrackingId,
        String publicCode,
        String idempotencyKey,
        CanonicalPayload payload,
        String actorId
    ) {
        validateIdempotencyKey(idempotencyKey);
        SustOperationRecord existing = operationRepository.findByIdempotencyKey(idempotencyKey).orElse(null);
        if (existing != null) {
            return reuseOrReject(existing, operationType, localTrackingId, publicCode, payload);
        }
        try {
            String operationId = operationRepository.createWrite(
                operationType,
                localTrackingId,
                publicCode,
                idempotencyKey,
                payload.sha256(),
                payload.json(),
                actorId,
                now()
            );
            return new WriteOperation(operationRepository.findById(operationId).orElseThrow(), false);
        } catch (DataIntegrityViolationException exception) {
            SustOperationRecord concurrent = operationRepository.findByIdempotencyKey(idempotencyKey)
                .orElseThrow(() -> exception);
            return reuseOrReject(concurrent, operationType, localTrackingId, publicCode, payload);
        }
    }

    private WriteOperation reuseOrReject(
        SustOperationRecord existing,
        String operationType,
        String localTrackingId,
        String publicCode,
        CanonicalPayload payload
    ) {
        boolean sameRequest = existing.operationType().equals(operationType)
            && java.util.Objects.equals(existing.localTrackingId(), localTrackingId)
            && java.util.Objects.equals(existing.targetPublicCode(), publicCode)
            && existing.requestHash().equals(payload.sha256());
        if (!sameRequest) {
            throw new SustIntegrationException(
                409,
                "La clave de idempotencia ya se utilizó con una solicitud diferente.",
                false
            );
        }
        if (!"SUCCEEDED".equals(existing.status())) {
            throw new SustIntegrationException(
                409,
                "La operación previa no tiene resultado confirmado; no se repetirá automáticamente.",
                "UNKNOWN".equals(existing.status()) || "PENDING".equals(existing.status())
            );
        }
        return new WriteOperation(existing, true);
    }

    private JsonNode parseSuccessfulJson(
        SustApiClient.RemoteResponse response,
        boolean trackingLookup,
        boolean optionalBody
    ) {
        if (!response.successful()) {
            int status = trackingLookup && response.httpStatus() == 404 ? 404 : 502;
            String message = response.httpStatus() == 401 || response.httpStatus() == 403
                ? "SUST rechazó la credencial o los permisos de integración."
                : trackingLookup && response.httpStatus() == 404
                    ? "SUST no encontró el seguimiento solicitado."
                    : "SUST devolvió un error HTTP.";
            throw new SustIntegrationException(
                status,
                message,
                response.httpStatus() >= 500,
                response.httpStatus()
            );
        }
        if (response.body().isBlank()) {
            if (optionalBody) {
                return NullNode.instance;
            }
            throw new SustIntegrationException(
                502,
                "SUST devolvió una respuesta JSON vacía.",
                true,
                response.httpStatus()
            );
        }
        try {
            JsonNode parsed = objectMapper.readTree(response.body());
            if (parsed == null) {
                throw new SustIntegrationException(
                    502,
                    "SUST devolvió una respuesta JSON vacía.",
                    true,
                    response.httpStatus()
                );
            }
            return parsed;
        } catch (JsonProcessingException exception) {
            throw new SustIntegrationException(
                502,
                "SUST devolvió una respuesta JSON inválida.",
                true,
                response.httpStatus()
            );
        }
    }

    private String canonicalHistoryHash(JsonNode history) {
        try {
            String input = objectMapper.writeValueAsString(history);
            String canonical = new JsonCanonicalizer(
                input.getBytes(StandardCharsets.UTF_8)
            ).getEncodedString();
            byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(canonical.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (IOException | NoSuchAlgorithmException exception) {
            throw new SustIntegrationException(
                502,
                "No se pudo calcular la huella SHA-256 del historial SUST.",
                true
            );
        }
    }

    private CanonicalPayload canonicalPayload(JsonNode payload) {
        if (payload == null || !payload.isObject()) {
            throw new ForensicValidationException("El payload remoto debe ser un objeto JSON.");
        }
        try {
            String input = objectMapper.writeValueAsString(payload);
            String canonical = new JsonCanonicalizer(input.getBytes(StandardCharsets.UTF_8)).getEncodedString();
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(StandardCharsets.UTF_8));
            return new CanonicalPayload(canonical, HexFormat.of().formatHex(digest));
        } catch (IOException | NoSuchAlgorithmException exception) {
            throw new ForensicValidationException("No se pudo validar el payload JSON de SUST.");
        }
    }

    private void finishFailedRead(String operationId, SustIntegrationException exception) {
        operationRepository.finish(
            operationId,
            "FAILED",
            exception.remoteHttpStatus(),
            "{\"error\":\"REMOTE_FAILURE\"}",
            now()
        );
    }

    private void finishFailedWrite(String operationId, SustIntegrationException exception) {
        boolean outcomeUnknown = exception.remoteOutcomeUnknown()
            || (exception.remoteHttpStatus() != null && exception.remoteHttpStatus() >= 500);
        operationRepository.finish(
            operationId,
            outcomeUnknown ? "UNKNOWN" : "FAILED",
            exception.remoteHttpStatus(),
            outcomeUnknown ? "{\"error\":\"OUTCOME_UNKNOWN\"}" : "{\"error\":\"REMOTE_FAILURE\"}",
            now()
        );
    }

    private String boundedJson(JsonNode value) {
        try {
            String json = objectMapper.writeValueAsString(value);
            if (json.length() <= MAX_STORED_RESPONSE_CHARS) {
                return json;
            }
            ObjectNode summary = objectMapper.createObjectNode();
            summary.put("responseTruncated", true);
            return objectMapper.writeValueAsString(summary);
        } catch (JsonProcessingException exception) {
            throw new SustIntegrationException(502, "No se pudo almacenar la respuesta de SUST.", true);
        }
    }

    private SustOperationResponse operationResponse(SustOperationRecord operation, boolean replayed) {
        JsonNode summary = NullNode.instance;
        if (operation.responseSummaryJson() != null) {
            try {
                summary = objectMapper.readTree(operation.responseSummaryJson());
            } catch (JsonProcessingException exception) {
                throw new SustIntegrationException(500, "El resumen de operación almacenado no es válido.", false);
            }
        }
        return response(
            operation.operationId(),
            operation.operationType(),
            operation.status(),
            operation.responseHttpStatus(),
            operation.updatedAt(),
            replayed,
            summary
        );
    }

    private SustOperationResponse response(
        String operationId,
        String operationType,
        String status,
        Integer responseHttpStatus,
        String timestamp,
        boolean replayed,
        JsonNode summary
    ) {
        SustOperationRecord stored = operationRepository.findById(operationId).orElse(null);
        return new SustOperationResponse(
            operationId,
            operationType,
            status,
            responseHttpStatus,
            stored == null ? timestamp : stored.createdAt(),
            stored == null ? timestamp : stored.updatedAt(),
            replayed,
            summary
        );
    }

    private UUID parseStoredTrackingUuid(String value) {
        try {
            UUID uuid = UUID.fromString(value);
            if (!uuid.toString().equalsIgnoreCase(value)) {
                throw new IllegalArgumentException("non-canonical UUID");
            }
            return uuid;
        } catch (IllegalArgumentException exception) {
            throw new SustIntegrationException(
                409,
                "El idTracking almacenado no es un UUID válido; el evento no se envió.",
                false
            );
        }
    }

    private void validateIdempotencyKey(String key) {
        if (key == null || !key.matches("[A-Za-z0-9._:-]{1,128}")) {
            throw new ForensicValidationException(
                "Idempotency-Key debe tener entre 1 y 128 caracteres alfanuméricos, punto, guion o dos puntos."
            );
        }
    }

    private void validatePublicCode(String publicCode) {
        if (publicCode == null || publicCode.isBlank() || !publicCode.equals(publicCode.strip())) {
            throw new ForensicValidationException("El código público de SUST es obligatorio.");
        }
    }

    private void requireAdministrator(String actorId) {
        requireRole(actorId, List.of("ADMINISTRADOR"), "administrar la integración con SUST");
    }

    private void requireRole(String actorId, List<String> roles, String permission) {
        userAccessRepository.requireActiveUserWithAnyRole(actorId, roles, permission);
    }

    private String now() {
        return Instant.now().toString();
    }

    private record CanonicalPayload(String json, String sha256) {
    }

    private record WriteOperation(SustOperationRecord record, boolean replay) {
    }
}
