package org.example.sustcustodia.evidence;

import java.util.Set;

import org.example.sustcustodia.persistence.EvidenceRecord;
import org.example.sustcustodia.persistence.EvidenceRepository;
import org.example.sustcustodia.persistence.UserAccessRepository;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;

@Service
public class EvidenceAccessService {

    private final EvidenceRepository evidenceRepository;
    private final UserAccessRepository userAccessRepository;

    public EvidenceAccessService(
        EvidenceRepository evidenceRepository,
        UserAccessRepository userAccessRepository
    ) {
        this.evidenceRepository = evidenceRepository;
        this.userAccessRepository = userAccessRepository;
    }

    public Visibility visibilityFor(String userId) {
        Set<String> roles = userAccessRepository.activeRoles(userId);
        return new Visibility(
            roles.contains("ADMINISTRADOR") || roles.contains("AUDITOR"),
            roles.contains("REGISTRADOR"),
            roles.contains("CUSTODIO")
        );
    }

    public void requireReadAccess(EvidenceRecord evidence, String userId) {
        Visibility visibility = visibilityFor(userId);
        if (visibility.unrestricted()) {
            return;
        }
        if (visibility.registeredByUser()
            && evidence.registeredByUserId().equals(userId)) {
            return;
        }
        if (visibility.custodianParticipant()
            && evidenceRepository.wasCustodyParticipant(evidence.evidenceId(), userId)) {
            return;
        }
        throw new AccessDeniedException("No tiene acceso a esta evidencia.");
    }

    public record Visibility(
        boolean unrestricted,
        boolean registeredByUser,
        boolean custodianParticipant
    ) {
    }
}
