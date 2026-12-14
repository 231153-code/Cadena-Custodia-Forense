package org.example.sustcustodia.integration;

import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import org.example.sustcustodia.api.ApiErrorResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;

@RestController
@RequestMapping("/api/sust")
@Validated
@SecurityRequirement(name = "bearerAuth")
public class SustIntegrationController {

    private final SustIntegrationService integrationService;

    public SustIntegrationController(SustIntegrationService integrationService) {
        this.integrationService = integrationService;
    }

    @GetMapping("/configuracion")
    @Operation(summary = "Consultar configuración y flujos de SUST")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Respuesta de configuración de SUST",
            content = @Content(schema = @Schema(implementation = SustQueryResponse.class))),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "Rol sin permiso",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "502", description = "SUST devolvió una respuesta inválida",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "503", description = "Integración sin configurar",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "504", description = "Tiempo de espera agotado",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public SustQueryResponse queryConfiguration(@AuthenticationPrincipal Jwt jwt) {
        return integrationService.queryConfiguration(jwt.getSubject());
    }

    @GetMapping("/seguimientos/{code}")
    @Operation(summary = "Consultar y registrar localmente un seguimiento por su código público")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Respuesta de seguimiento de SUST",
            content = @Content(schema = @Schema(implementation = SustQueryResponse.class))),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "Rol sin permiso",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "404", description = "Seguimiento inexistente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "502", description = "Error o respuesta inválida de SUST",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "504", description = "Tiempo de espera agotado",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public SustQueryResponse queryTracking(
        @PathVariable @NotBlank @Size(max = 512) String code,
        @AuthenticationPrincipal Jwt jwt
    ) {
        return integrationService.queryTracking(code, jwt.getSubject());
    }

    @PostMapping("/seguimientos/{code}/evidencias")
    @Operation(summary = "Vincular localmente evidencias visibles a un seguimiento consultado")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Estado actualizado de las vinculaciones",
            content = @Content(schema = @Schema(implementation = SustLinkStatusResponse.class))),
        @ApiResponse(responseCode = "400", description = "Lista de evidencias inválida",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "No tiene acceso a una evidencia",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "404", description = "Seguimiento o evidencia inexistente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public SustLinkStatusResponse linkEvidence(
        @PathVariable @NotBlank @Size(max = 512) String code,
        @Valid @RequestBody SustLinkRequest request,
        @AuthenticationPrincipal Jwt jwt
    ) {
        return integrationService.linkEvidence(code, request.evidenceIds(), jwt.getSubject());
    }

    @GetMapping("/seguimientos/{code}/vinculacion")
    @Operation(summary = "Consultar el estado local de vinculación y última consulta")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Estado local de vinculación",
            content = @Content(schema = @Schema(implementation = SustLinkStatusResponse.class))),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "Rol sin permiso",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "404", description = "No existe consulta local",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public SustLinkStatusResponse getLinkStatus(
        @PathVariable @NotBlank @Size(max = 512) String code,
        @AuthenticationPrincipal Jwt jwt
    ) {
        return integrationService.getLinkStatus(code, jwt.getSubject());
    }

    @PutMapping("/seguimientos/{code}/id-tracking")
    @Operation(summary = "Registrar el idTracking UUID confirmado por un administrador")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Identificador remoto asociado localmente",
            content = @Content(schema = @Schema(implementation = SustLinkStatusResponse.class))),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "Solo ADMINISTRADOR puede asignarlo",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "404", description = "Primero debe consultar el código público",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "409", description = "UUID en conflicto con otro seguimiento",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public SustLinkStatusResponse assignKnownTrackingId(
        @PathVariable @NotBlank @Size(max = 512) String code,
        @Valid @RequestBody SustTrackingIdRequest request,
        @AuthenticationPrincipal Jwt jwt
    ) {
        return integrationService.assignKnownTrackingId(code, request.idTracking(), jwt.getSubject());
    }

    @PostMapping("/seguimientos")
    @Operation(summary = "Enviar explícitamente una solicitud de creación a SUST")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Operación idempotente ya completada"),
        @ApiResponse(responseCode = "201", description = "Seguimiento creado en SUST"),
        @ApiResponse(responseCode = "400", description = "Payload o clave de idempotencia inválida",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "Solo ADMINISTRADOR puede crear seguimientos",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "409", description = "Clave de idempotencia en conflicto o resultado pendiente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "502", description = "Error remoto",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "503", description = "Integración sin configurar",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "504", description = "Resultado remoto desconocido por timeout",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public ResponseEntity<SustOperationResponse> createTracking(
        @RequestHeader("Idempotency-Key")
        @Pattern(regexp = "[A-Za-z0-9._:-]{1,128}") String idempotencyKey,
        @RequestBody JsonNode payload,
        @AuthenticationPrincipal Jwt jwt
    ) {
        SustOperationResponse result = integrationService.createTracking(
            payload,
            idempotencyKey,
            jwt.getSubject()
        );
        return writeResponse(result);
    }

    @PostMapping("/seguimientos/{code}/eventos")
    @Operation(summary = "Enviar explícitamente un evento usando el UUID remoto idTracking")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Operación idempotente ya completada",
            content = @Content(schema = @Schema(implementation = SustOperationResponse.class))),
        @ApiResponse(responseCode = "201", description = "Evento registrado en SUST",
            content = @Content(schema = @Schema(implementation = SustOperationResponse.class))),
        @ApiResponse(responseCode = "400", description = "Payload o clave de idempotencia inválida",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "Solo ADMINISTRADOR puede registrar eventos",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "404", description = "Código local no consultado",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "409", description = "Falta idTracking o existe una operación pendiente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "502", description = "Error remoto",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "503", description = "Integración sin configurar",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "504", description = "Resultado remoto desconocido por timeout",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public ResponseEntity<SustOperationResponse> recordEvent(
        @PathVariable @NotBlank @Size(max = 512) String code,
        @RequestHeader("Idempotency-Key")
        @Pattern(regexp = "[A-Za-z0-9._:-]{1,128}") String idempotencyKey,
        @RequestBody JsonNode payload,
        @AuthenticationPrincipal Jwt jwt
    ) {
        SustOperationResponse result = integrationService.recordEvent(
            code,
            payload,
            idempotencyKey,
            jwt.getSubject()
        );
        return writeResponse(result);
    }

    @GetMapping("/operaciones/{operationId}")
    @Operation(summary = "Consultar el estado resumido de una operación de integración")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Estado de operación",
            content = @Content(schema = @Schema(implementation = SustOperationResponse.class))),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "No tiene permiso para esta operación",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "404", description = "Operación inexistente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public SustOperationResponse getOperation(
        @PathVariable UUID operationId,
        @AuthenticationPrincipal Jwt jwt
    ) {
        return integrationService.getOperation(operationId.toString(), jwt.getSubject());
    }

    private ResponseEntity<SustOperationResponse> writeResponse(SustOperationResponse response) {
        int status = response.replayed()
            ? HttpStatus.OK.value()
            : response.responseHttpStatus() != null && response.responseHttpStatus() == HttpStatus.CREATED.value()
                ? HttpStatus.CREATED.value()
                : HttpStatus.OK.value();
        return ResponseEntity.status(status).body(response);
    }
}
