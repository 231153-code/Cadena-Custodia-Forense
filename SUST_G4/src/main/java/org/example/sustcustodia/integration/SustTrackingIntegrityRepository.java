package org.example.sustcustodia.integration;

import java.util.List;
import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class SustTrackingIntegrityRepository {

    private final JdbcTemplate jdbcTemplate;

    public SustTrackingIntegrityRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public boolean recordIfChanged(
        String localTrackingId,
        String operationId,
        String historySha256,
        int eventCount,
        String observedAt
    ) {
        List<String> previous = jdbcTemplate.queryForList(
            """
                SELECT history_sha256
                FROM sust_tracking_integrity
                WHERE local_tracking_id = ?
                ORDER BY observed_at DESC, observation_id DESC
                LIMIT 1
                """,
            String.class,
            localTrackingId
        );

        String previousHash = previous.isEmpty() ? null : previous.get(0);

        if (historySha256.equals(previousHash)) {
            return false;
        }

        jdbcTemplate.update(
            """
                INSERT INTO sust_tracking_integrity (
                    observation_id, local_tracking_id, operation_id,
                    previous_sha256, history_sha256, history_event_count,
                    observed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
            UUID.randomUUID().toString(),
            localTrackingId,
            operationId,
            previousHash,
            historySha256,
            eventCount,
            observedAt
        );
        return true;
    }
}
