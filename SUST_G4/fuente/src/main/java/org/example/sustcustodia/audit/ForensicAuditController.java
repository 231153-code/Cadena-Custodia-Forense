package org.example.sustcustodia.audit;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auditoria")
@SecurityRequirement(name = "bearerAuth")
public class ForensicAuditController {

    private final ForensicAuditVerificationService verificationService;

    public ForensicAuditController(ForensicAuditVerificationService verificationService) {
        this.verificationService = verificationService;
    }

    @GetMapping("/verificar")
    @Operation(summary = "Verificar la integridad del registro forense externo")
    public ForensicAuditVerificationResult verify(@AuthenticationPrincipal Jwt jwt) {
        return verificationService.verify(jwt.getSubject());
    }
}
