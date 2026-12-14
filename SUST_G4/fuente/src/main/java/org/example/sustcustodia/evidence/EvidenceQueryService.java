package org.example.sustcustodia.evidence;

import java.io.IOException;
import java.util.List;

import org.example.sustcustodia.exception.EvidenceNotFoundException;
import org.example.sustcustodia.exception.EvidenceStorageException;
import org.example.sustcustodia.exception.ForensicValidationException;
import org.example.sustcustodia.persistence.CustodyEventRecord;
import org.example.sustcustodia.persistence.CustodyEventRepository;
import org.example.sustcustodia.persistence.EvidenceRecord;
import org.example.sustcustodia.persistence.EvidenceRepository;
import org.example.sustcustodia.storage.EvidenceFileStorage;
import org.springframework.stereotype.Service;

@Service
public class EvidenceQueryService {

    private static final int MAX_PAGE_SIZE = 100;

    private final EvidenceRepository evidenceRepository;
    private final CustodyEventRepository eventRepository;
    private final EvidenceAccessService accessService;
    private final EvidenceFileStorage fileStorage;

    public EvidenceQueryService(
        EvidenceRepository evidenceRepository,
        CustodyEventRepository eventRepository,
        EvidenceAccessService accessService,
        EvidenceFileStorage fileStorage
    ) {
        this.evidenceRepository = evidenceRepository;
        this.eventRepository = eventRepository;
        this.accessService = accessService;
        this.fileStorage = fileStorage;
    }

    public PageResponse<EvidenceResponse> list(String userId, int page, int size) {
        if (page < 0 || size < 1 || size > MAX_PAGE_SIZE) {
            throw new ForensicValidationException(
                "La paginación debe tener page >= 0 y size entre 1 y 100."
            );
        }
        EvidenceAccessService.Visibility visibility = accessService.visibilityFor(userId);
        long offset = (long) page * size;
        List<EvidenceResponse> items = evidenceRepository.findVisiblePage(
                userId,
                visibility.unrestricted(),
                visibility.registeredByUser(),
                visibility.custodianParticipant(),
                size,
                offset
            ).stream()
            .map(this::toEvidenceResponse)
            .toList();
        long total = evidenceRepository.countVisible(
            userId,
            visibility.unrestricted(),
            visibility.registeredByUser(),
            visibility.custodianParticipant()
        );
        int totalPages = (int) Math.ceil((double) total / size);
        return new PageResponse<>(items, page, size, total, totalPages);
    }

    public EvidenceResponse get(String evidenceId, String userId) {
        return toEvidenceResponse(requireReadableEvidence(evidenceId, userId));
    }

    public EvidenceDownload download(String evidenceId, String userId) {
        EvidenceRecord evidence = requireReadableEvidence(evidenceId, userId);
        try {
            return new EvidenceDownload(
                fileStorage.open(evidence.storageKey()),
                evidence.originalFilename(),
                evidence.mimeType(),
                evidence.sizeBytes()
            );
        } catch (IOException exception) {
            throw new EvidenceStorageException("No se pudo leer el archivo de evidencia.", exception);
        }
    }

    public List<CustodyEventResponse> events(String evidenceId, String userId) {
        requireReadableEvidence(evidenceId, userId);
        return eventRepository.findByEvidenceId(evidenceId).stream()
            .map(this::toEventResponse)
            .toList();
    }

    private EvidenceRecord requireReadableEvidence(String evidenceId, String userId) {
        EvidenceRecord evidence = evidenceRepository.findById(evidenceId)
            .orElseThrow(() -> new EvidenceNotFoundException(evidenceId));
        accessService.requireReadAccess(evidence, userId);
        return evidence;
    }

    private EvidenceResponse toEvidenceResponse(EvidenceRecord evidence) {
        return new EvidenceResponse(
            evidence.evidenceId(),
            evidence.name(),
            evidence.description(),
            evidence.originalFilename(),
            evidence.sizeBytes(),
            evidence.mimeType(),
            evidence.hashAlgorithm(),
            evidence.contentHash(),
            evidence.registeredByUserId(),
            evidence.registeredAt(),
            evidence.initialChainVersion(),
            evidence.initialChainHash(),
            evidence.custodyEventCount(),
            evidence.custodyHeadHash()
        );
    }

    private CustodyEventResponse toEventResponse(CustodyEventRecord event) {
        return new CustodyEventResponse(
            event.eventId(),
            event.evidenceId(),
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
            event.canonicalVersion(),
            event.previousEventHash(),
            event.eventHash()
        );
    }
}
