package org.example.sustcustodia.custody;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.example.sustcustodia.audit.ForensicAuditLogService;
import org.example.sustcustodia.crypto.CustodyEventHashInput;
import org.example.sustcustodia.crypto.ForensicHashService;
import org.example.sustcustodia.crypto.ForensicTimestamp;
import org.example.sustcustodia.exception.EvidenceNotFoundException;
import org.example.sustcustodia.exception.ForensicValidationException;
import org.example.sustcustodia.persistence.CustodyEventRecord;
import org.example.sustcustodia.persistence.CustodyEventRepository;
import org.example.sustcustodia.persistence.EvidenceRecord;
import org.example.sustcustodia.persistence.EvidenceRepository;
import org.example.sustcustodia.persistence.UserAccessRepository;
import org.example.sustcustodia.validation.ForensicInputValidator;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class CustodyService {

    private final EvidenceRepository evidenceRepository;
    private final CustodyEventRepository eventRepository;
    private final UserAccessRepository userAccessRepository;
    private final ForensicHashService hashService;
    private final ForensicInputValidator inputValidator;
    private final ForensicAuditLogService auditLogService;
    private final TransactionTemplate transactionTemplate;

    public CustodyService(
        EvidenceRepository evidenceRepository,
        CustodyEventRepository eventRepository,
        UserAccessRepository userAccessRepository,
        ForensicHashService hashService,
        ForensicInputValidator inputValidator,
        ForensicAuditLogService auditLogService,
        PlatformTransactionManager transactionManager
    ) {
        this.evidenceRepository = evidenceRepository;
        this.eventRepository = eventRepository;
        this.userAccessRepository = userAccessRepository;
        this.hashService = hashService;
        this.inputValidator = inputValidator;
        this.auditLogService = auditLogService;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    public CustodyEventReceipt record(String evidenceId, CustodyEventCommand command) {
        inputValidator.validateCustodyEvent(evidenceId, command);
        CustodyEventReceipt receipt = transactionTemplate.execute(status -> {
            userAccessRepository.requireActiveUserWithAnyRole(
                command.recordedByUserId(),
                List.of("REGISTRADOR", "CUSTODIO"),
                "registrar eventos de custodia"
            );

            EvidenceRecord evidence = evidenceRepository.findById(evidenceId)
                .orElseThrow(() -> new EvidenceNotFoundException(evidenceId));
            if (evidence.custodyEventCount() == Long.MAX_VALUE) {
                throw new ForensicValidationException("La secuencia de custodia excedió el límite");
            }

            String deliveredByName = command.deliveredByUserId() == null
                ? null
                : userAccessRepository.requireActiveUserWithRole(
                    command.deliveredByUserId(),
                    "CUSTODIO",
                    "entregar evidencias"
                );
            String receivedByName = command.receivedByUserId() == null
                ? null
                : userAccessRepository.requireActiveUserWithRole(
                    command.receivedByUserId(),
                    "CUSTODIO",
                    "recibir evidencias"
                );

            long sequence = evidence.custodyEventCount() + 1;
            String eventId = UUID.randomUUID().toString();
            String occurredAt = ForensicTimestamp.formatUtcMillis(
                command.occurredAt() == null ? Instant.now() : command.occurredAt()
            );
            String recordedAt = ForensicTimestamp.formatUtcMillis(Instant.now());
            String previousHash = evidence.custodyHeadHash();
            CustodyEventHashInput hashInput = new CustodyEventHashInput(
                1,
                eventId,
                evidenceId,
                evidence.contentHash(),
                sequence,
                command.action().name(),
                command.reason(),
                command.deliveredByUserId(),
                deliveredByName,
                command.receivedByUserId(),
                receivedByName,
                command.recordedByUserId(),
                occurredAt,
                recordedAt,
                previousHash
            );
            String eventHash = hashService.custodyEventHash(hashInput);

            eventRepository.insert(new CustodyEventRecord(
                eventId,
                evidenceId,
                sequence,
                command.action().name(),
                command.reason(),
                command.deliveredByUserId(),
                deliveredByName,
                command.receivedByUserId(),
                receivedByName,
                command.recordedByUserId(),
                occurredAt,
                recordedAt,
                1,
                previousHash,
                eventHash
            ));

            return new CustodyEventReceipt(
                eventId,
                evidenceId,
                sequence,
                command.action(),
                occurredAt,
                recordedAt,
                previousHash,
                eventHash
            );
        });
        if (receipt == null) {
            throw new IllegalStateException("La transacción no devolvió el evento de custodia.");
        }
        auditLogService.custodyEventRecorded(receipt, command.recordedByUserId());
        return receipt;
    }
}
