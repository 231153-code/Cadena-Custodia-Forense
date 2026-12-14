package org.example.sustcustodia.evidence;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import org.example.sustcustodia.crypto.CustodyEventHashInput;
import org.example.sustcustodia.crypto.ForensicHashService;
import org.example.sustcustodia.exception.EvidenceStorageException;
import org.example.sustcustodia.exception.EvidenceNotFoundException;
import org.example.sustcustodia.exception.ForensicHashException;
import org.example.sustcustodia.exception.ForensicValidationException;
import org.example.sustcustodia.persistence.CustodyEventRecord;
import org.example.sustcustodia.persistence.CustodyEventRepository;
import org.example.sustcustodia.persistence.EvidenceRecord;
import org.example.sustcustodia.persistence.EvidenceRepository;
import org.example.sustcustodia.persistence.UserAccessRepository;
import org.example.sustcustodia.storage.EvidenceFileStorage;
import org.example.sustcustodia.storage.FileDigest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class EvidenceVerificationService {

    private final EvidenceRepository evidenceRepository;
    private final CustodyEventRepository eventRepository;
    private final UserAccessRepository userAccessRepository;
    private final EvidenceFileStorage fileStorage;
    private final ForensicHashService hashService;
    private final TransactionTemplate transactionTemplate;

    public EvidenceVerificationService(
        EvidenceRepository evidenceRepository,
        CustodyEventRepository eventRepository,
        UserAccessRepository userAccessRepository,
        EvidenceFileStorage fileStorage,
        ForensicHashService hashService,
        PlatformTransactionManager transactionManager
    ) {
        this.evidenceRepository = evidenceRepository;
        this.eventRepository = eventRepository;
        this.userAccessRepository = userAccessRepository;
        this.fileStorage = fileStorage;
        this.hashService = hashService;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    public EvidenceVerificationResult verify(String evidenceId, String requestedByUserId) {
        return transactionTemplate.execute(status -> {
            userAccessRepository.requireActiveUserWithAnyRole(
                requestedByUserId,
                List.of("ADMINISTRADOR", "AUDITOR"),
                "verificar integridad forense"
            );
            EvidenceRecord evidence = evidenceRepository.findById(evidenceId)
                .orElseThrow(() -> new EvidenceNotFoundException(evidenceId));
            List<CustodyEventRecord> events = eventRepository.findByEvidenceId(evidenceId);
            List<String> issues = new ArrayList<>();

            boolean fileValid = verifyStoredFile(evidence, issues);
            boolean initialValid = verifyInitialHash(evidence, issues);
            boolean eventsValid = verifyEvents(evidence, events, issues);
            boolean headValid = verifyHead(evidence, events, issues);
            boolean valid = fileValid && initialValid && eventsValid && headValid;

            return new EvidenceVerificationResult(
                evidenceId,
                valid,
                fileValid,
                initialValid,
                eventsValid,
                headValid,
                evidence.custodyEventCount(),
                events.size(),
                List.copyOf(issues)
            );
        });
    }

    private boolean verifyStoredFile(EvidenceRecord evidence, List<String> issues) {
        try {
            FileDigest actual = fileStorage.digest(evidence.storageKey());
            boolean sizeMatches = actual.sizeBytes() == evidence.sizeBytes();
            boolean hashMatches = actual.sha256().equals(evidence.contentHash());
            if (!sizeMatches) {
                issues.add("FILE_SIZE_MISMATCH");
            }
            if (!hashMatches) {
                issues.add("FILE_HASH_MISMATCH");
            }
            return sizeMatches && hashMatches;
        } catch (IOException | EvidenceStorageException exception) {
            issues.add("FILE_NOT_READABLE");
            return false;
        }
    }

    private boolean verifyInitialHash(EvidenceRecord evidence, List<String> issues) {
        if (evidence.initialChainVersion() != 1) {
            issues.add("INITIAL_CHAIN_VERSION_UNSUPPORTED");
            return false;
        }
        try {
            String expected = hashService.initialChainHash(
                evidence.evidenceId(),
                evidence.contentHash()
            );
            if (!Objects.equals(expected, evidence.initialChainHash())) {
                issues.add("INITIAL_CHAIN_HASH_MISMATCH");
                return false;
            }
            return true;
        } catch (ForensicHashException | ForensicValidationException exception) {
            issues.add("INITIAL_CHAIN_HASH_UNVERIFIABLE");
            return false;
        }
    }

    private boolean verifyEvents(
        EvidenceRecord evidence,
        List<CustodyEventRecord> events,
        List<String> issues
    ) {
        boolean valid = true;
        if (evidence.custodyEventCount() != events.size()) {
            issues.add("EVENT_COUNT_MISMATCH");
            valid = false;
        }

        long expectedSequence = 1;
        String expectedPreviousHash = evidence.initialChainHash();
        for (CustodyEventRecord event : events) {
            if (event.sequence() != expectedSequence) {
                issues.add("EVENT_SEQUENCE_MISMATCH:" + event.eventId());
                valid = false;
            }
            if (!Objects.equals(event.previousEventHash(), expectedPreviousHash)) {
                issues.add("EVENT_PREVIOUS_HASH_MISMATCH:" + event.eventId());
                valid = false;
            }
            if (event.canonicalVersion() != 1) {
                issues.add("EVENT_CANONICAL_VERSION_UNSUPPORTED:" + event.eventId());
                valid = false;
            } else {
                try {
                    String expectedHash = hashService.custodyEventHash(toHashInput(evidence, event));
                    if (!Objects.equals(expectedHash, event.eventHash())) {
                        issues.add("EVENT_HASH_MISMATCH:" + event.eventId());
                        valid = false;
                    }
                } catch (ForensicHashException | ForensicValidationException exception) {
                    issues.add("EVENT_HASH_UNVERIFIABLE:" + event.eventId());
                    valid = false;
                }
            }
            expectedSequence++;
            expectedPreviousHash = event.eventHash();
        }
        return valid;
    }

    private boolean verifyHead(
        EvidenceRecord evidence,
        List<CustodyEventRecord> events,
        List<String> issues
    ) {
        String expectedHead = events.isEmpty()
            ? evidence.initialChainHash()
            : events.get(events.size() - 1).eventHash();
        if (!Objects.equals(evidence.custodyHeadHash(), expectedHead)) {
            issues.add("CHAIN_HEAD_MISMATCH");
            return false;
        }
        return true;
    }

    private CustodyEventHashInput toHashInput(
        EvidenceRecord evidence,
        CustodyEventRecord event
    ) {
        return new CustodyEventHashInput(
            event.canonicalVersion(),
            event.eventId(),
            event.evidenceId(),
            evidence.contentHash(),
            event.sequence(),
            event.action(),
            event.reason(),
            event.deliveredByUserId(),
            event.deliveredByNameSnapshot(),
            event.receivedByUserId(),
            event.receivedByNameSnapshot(),
            event.recordedByUserId(),
            event.occurredAt(),
            event.recordedAt(),
            event.previousEventHash()
        );
    }
}
