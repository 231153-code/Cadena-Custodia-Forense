package org.example.sustcustodia.evidence;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.example.sustcustodia.custody.CustodyEventCommand;
import org.example.sustcustodia.custody.CustodyEventReceipt;
import org.example.sustcustodia.custody.CustodyEventRequest;
import org.example.sustcustodia.custody.CustodyService;
import org.example.sustcustodia.validation.FileUploadValidator;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import org.example.sustcustodia.api.ApiErrorResponse;

@RestController
@RequestMapping("/api/evidencias")
@Validated
@SecurityRequirement(name = "bearerAuth")
public class EvidenceController {

    private final EvidenceService evidenceService;
    private final EvidenceQueryService queryService;
    private final EvidenceVerificationService verificationService;
    private final CustodyService custodyService;
    private final FileUploadValidator uploadValidator;

    public EvidenceController(
        EvidenceService evidenceService,
        EvidenceQueryService queryService,
        EvidenceVerificationService verificationService,
        CustodyService custodyService,
        FileUploadValidator uploadValidator
    ) {
        this.evidenceService = evidenceService;
        this.queryService = queryService;
        this.verificationService = verificationService;
        this.custodyService = custodyService;
        this.uploadValidator = uploadValidator;
    }

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @Operation(summary = "Registrar una evidencia digital")
    @ApiResponses({
        @ApiResponse(responseCode = "201", description = "Evidencia registrada",
            content = @Content(schema = @Schema(implementation = EvidenceReceipt.class))),
        @ApiResponse(responseCode = "400", description = "Metadatos o archivo inválidos",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "Rol sin permiso",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "413", description = "Archivo demasiado grande",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "415", description = "Tipo de archivo no permitido",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public ResponseEntity<EvidenceReceipt> register(
        @RequestParam("name") String name,
        @RequestParam(value = "description", required = false) String description,
        @RequestPart("file") MultipartFile file,
        @AuthenticationPrincipal Jwt jwt
    ) throws IOException {
        String mimeType = uploadValidator.validate(file);
        EvidenceReceipt receipt;
        try (InputStream content = file.getInputStream()) {
            receipt = evidenceService.register(new EvidenceRegistrationRequest(
                name,
                description,
                file.getOriginalFilename(),
                mimeType,
                content,
                jwt.getSubject()
            ));
        }
        return ResponseEntity.created(
            ServletUriComponentsBuilder.fromCurrentContextPath()
                .path("/api/evidencias/{id}")
                .buildAndExpand(receipt.evidenceId())
                .toUri()
        ).body(receipt);
    }

    @GetMapping
    @Operation(summary = "Listar evidencias accesibles con paginación")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Página de evidencias"),
        @ApiResponse(responseCode = "400", description = "Paginación inválida",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "Rol sin permiso",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public PageResponse<EvidenceResponse> list(
        @RequestParam(defaultValue = "0") @Min(0) int page,
        @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size,
        @AuthenticationPrincipal Jwt jwt
    ) {
        return queryService.list(jwt.getSubject(), page, size);
    }

    @GetMapping("/{id}")
    @Operation(summary = "Consultar metadatos de una evidencia")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Metadatos de la evidencia"),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "Evidencia fuera del alcance del usuario",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "404", description = "Evidencia inexistente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public EvidenceResponse get(
        @PathVariable UUID id,
        @AuthenticationPrincipal Jwt jwt
    ) {
        return queryService.get(id.toString(), jwt.getSubject());
    }

    @GetMapping("/{id}/archivo")
    @Operation(summary = "Descargar el archivo original autorizado")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Archivo original",
            content = @Content(mediaType = MediaType.APPLICATION_OCTET_STREAM_VALUE)),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "Evidencia fuera del alcance del usuario",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "404", description = "Evidencia inexistente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public ResponseEntity<InputStreamResource> download(
        @PathVariable UUID id,
        @AuthenticationPrincipal Jwt jwt
    ) {
        EvidenceDownload file = queryService.download(id.toString(), jwt.getSubject());
        ContentDisposition disposition = ContentDisposition.attachment()
            .filename(file.filename(), StandardCharsets.UTF_8)
            .build();
        return ResponseEntity.ok()
            .cacheControl(CacheControl.noStore())
            .header(HttpHeaders.CONTENT_DISPOSITION, disposition.toString())
            .header("X-Content-Type-Options", "nosniff")
            .contentType(MediaType.parseMediaType(file.mimeType()))
            .contentLength(file.sizeBytes())
            .body(new InputStreamResource(file.content()));
    }

    @GetMapping("/{id}/verificar")
    @Operation(summary = "Verificar criptográficamente archivo y cadena")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Resultado de verificación",
            content = @Content(schema = @Schema(implementation = EvidenceVerificationResult.class))),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "Rol sin permiso",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "404", description = "Evidencia inexistente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public EvidenceVerificationResult verify(
        @PathVariable UUID id,
        @AuthenticationPrincipal Jwt jwt
    ) {
        return verificationService.verify(id.toString(), jwt.getSubject());
    }

    @PostMapping("/{id}/eventos")
    @Operation(summary = "Agregar un evento append-only de custodia")
    @ApiResponses({
        @ApiResponse(responseCode = "201", description = "Evento agregado",
            content = @Content(schema = @Schema(implementation = CustodyEventReceipt.class))),
        @ApiResponse(responseCode = "400", description = "Evento inválido",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "Rol o evidencia fuera del alcance",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "404", description = "Evidencia o usuario inexistente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public ResponseEntity<CustodyEventReceipt> recordEvent(
        @PathVariable UUID id,
        @Valid @RequestBody CustodyEventRequest request,
        @AuthenticationPrincipal Jwt jwt
    ) {
        queryService.get(id.toString(), jwt.getSubject());
        CustodyEventReceipt receipt = custodyService.record(
            id.toString(),
            new CustodyEventCommand(
                request.action(),
                request.reason(),
                request.deliveredByUserId(),
                request.receivedByUserId(),
                request.occurredAt(),
                jwt.getSubject()
            )
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(receipt);
    }

    @GetMapping("/{id}/eventos")
    @Operation(summary = "Consultar el historial de custodia")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "Eventos en orden de secuencia"),
        @ApiResponse(responseCode = "401", description = "Token inválido o ausente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "403", description = "Evidencia fuera del alcance del usuario",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class))),
        @ApiResponse(responseCode = "404", description = "Evidencia inexistente",
            content = @Content(schema = @Schema(implementation = ApiErrorResponse.class)))
    })
    public java.util.List<CustodyEventResponse> events(
        @PathVariable UUID id,
        @AuthenticationPrincipal Jwt jwt
    ) {
        return queryService.events(id.toString(), jwt.getSubject());
    }
}
