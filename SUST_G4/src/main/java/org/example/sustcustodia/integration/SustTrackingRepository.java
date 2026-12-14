package org.example.sustcustodia.integration;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class SustTrackingRepository {

    private final JdbcTemplate jdbcTemplate;

    public SustTrackingRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Optional<SustTrackingRecord> findByPublicCode(String publicCode) {
        List<SustTrackingRecord> matches = jdbcTemplate.query(
            """
                SELECT local_tracking_id, public_code, sust_tracking_uuid,
                       registered_at, last_consulted_at
                FROM sust_tracking
                WHERE public_code = ?
                """,
            (resultSet, rowNumber) -> new SustTrackingRecord(
                resultSet.getString("local_tracking_id"),
                resultSet.getString("public_code"),
                resultSet.getString("sust_tracking_uuid"),
                resultSet.getString("registered_at"),
                resultSet.getString("last_consulted_at")
            ),
            publicCode
        );
        return matches.stream().findFirst();
    }

    public SustTrackingRecord recordConsultation(String publicCode, String consultedAt) {
        jdbcTemplate.update(
            """
                INSERT INTO sust_tracking (
                    local_tracking_id, public_code, registered_at, last_consulted_at
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT(public_code) DO UPDATE SET
                    last_consulted_at = excluded.last_consulted_at
                """,
            UUID.randomUUID().toString(),
            publicCode,
            consultedAt,
            consultedAt
        );
        return findByPublicCode(publicCode).orElseThrow();
    }

    public void linkEvidence(String evidenceId, String localTrackingId, String userId, String linkedAt) {
        jdbcTemplate.update(
            """
                INSERT INTO evidence_sust_tracking (
                    evidence_id, local_tracking_id, linked_by_user_id, linked_at
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT(evidence_id, local_tracking_id) DO NOTHING
                """,
            evidenceId,
            localTrackingId,
            userId,
            linkedAt
        );
    }

    public List<String> findLinkedEvidenceIds(String localTrackingId) {
        return jdbcTemplate.queryForList(
            """
                SELECT evidence_id
                FROM evidence_sust_tracking
                WHERE local_tracking_id = ?
                ORDER BY linked_at, evidence_id
                """,
            String.class,
            localTrackingId
        );
    }

    public boolean assignSustTrackingUuid(String localTrackingId, String sustTrackingUuid) {
        int changed = jdbcTemplate.update(
            """
                UPDATE sust_tracking
                SET sust_tracking_uuid = ?
                WHERE local_tracking_id = ?
                  AND (sust_tracking_uuid IS NULL OR sust_tracking_uuid = ?)
                """,
            sustTrackingUuid,
            localTrackingId,
            sustTrackingUuid
        );
        return changed == 1;
    }
}
