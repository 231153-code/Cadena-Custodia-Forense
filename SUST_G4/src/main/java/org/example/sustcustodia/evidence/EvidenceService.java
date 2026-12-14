package org.example.sustcustodia.evidence;

import java.io.IOException;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.example.sustcustodia.audit.ForensicAuditLogService;
import org.example.sustcustodia.crypto.ForensicHashService;
import org.example.sustcustodia.crypto.ForensicTimestamp;
import org.example.sustcustodia.exception.EvidenceStorageException;
import org.example.sustcustodia.persistence.EvidenceRecord;
import org.example.sustcustodia.persistence.EvidenceRepository;
import org.example.sustcustodia.persistence.UserAccessRepository;
import org.example.sustcustodia.storage.EvidenceFileStorage;
import org.example.sustcustodia.storage.StoredEvidenceFile;
import org.example.sustcustodia.validation.ForensicInputValidator;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class EvidenceService {

    private final EvidenceRepository evidenceRepository;
    private final UserAccessRepository userAccessRepository;
    private final EvidenceFileStorage fileStorage;
    private final ForensicHashService hashService;
    private final ForensicInputValidator inputValidator;
    private final ForensicAuditLogService auditLogService;
    private final TransactionTemplate transactionTemplate;

    public EvidenceService(
        EvidenceRepository evidenceRepository,
        UserAccessRepository userAccessRepository,
        EvidenceFileStorage fileStorage,
        ForensicHashService hashService,
        ForensicInputValidator inputValidator,
        ForensicAuditLogService auditLogService,
        PlatformTransactionManager transactionManager
    ) {
        this.evidenceRepository = evidenceRepository;
        this.userAccessRepository = userAccessRepository;
        this.fileStorage = fileStorage;
        this.hashService = hashService;
        this.inputValidator = inputValidator;
        this.auditLogService = auditLogService;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    public EvidenceReceipt register(EvidenceRegistrationRequest request) {
        inputValidator.validateEvidenceRegistration(request);
        userAccessRepository.requireActiveUserWithAnyRole(
            request.registeredByUserId(),
            List.of("ADMINISTRADOR", "REGISTRADOR"),
            "registrar evidencias"
        );
        String evidenceId = UUID.randomUUID().toString();
        StoredEvidenceFile storedFile = fileStorage.store(evidenceId, request.content());

        EvidenceReceipt receipt;
        try {
            String registeredAt = ForensicTimestamp.formatUtcMillis(Instant.now());
            String initialHash = hashService.initialChainHash(evidenceId, storedFile.sha256());
            EvidenceRecord evidence = new EvidenceRecord(
                evidenceId,
                request.name(),
                request.description(),
                request.originalFilename(),
                storedFile.storageKey(),
                storedFile.sizeBytes(),
                request.mimeType(),
                "SHA-256",
                storedFile.sha256(),
                request.registeredByUserId(),
                registeredAt,
                1,
                initialHash,
                0,
                initialHash
            );

            transactionTemplate.execute(status -> {
                userAccessRepository.requireActiveUserWithAnyRole(
                    request.registeredByUserId(),
                    List.of("ADMINISTRADOR", "REGISTRADOR"),
                    "registrar evidencias"
                );
                evidenceRepository.insert(evidence);
                return null;
            });

            receipt = new EvidenceReceipt(
                evidenceId,
                request.name(),
                request.originalFilename(),
                storedFile.sizeBytes(),
                request.mimeType(),
                storedFile.sha256(),
                registeredAt,
                initialHash
            );
        } catch (RuntimeException failure) {
            try {
                fileStorage.delete(storedFile.storageKey());
            } catch (IOException | SecurityException cleanupFailure) {
                failure.addSuppressed(cleanupFailure);
            }
            throw failure;
        }
        auditLogService.evidenceRegistered(receipt, request.registeredByUserId());
        return receipt;
    }

}
