package org.example.sustcustodia.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Optional;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class EvidenceRepository {

    private static final String SELECT_COLUMNS = """
        SELECT evidence_id, name, description, original_filename, storage_key,
               size_bytes, mime_type, hash_algorithm, content_hash,
               registered_by_user_id, registered_at, initial_chain_version,
               initial_chain_hash, custody_event_count, custody_head_hash
        FROM evidence
        """;

    private static final RowMapper<EvidenceRecord> ROW_MAPPER = EvidenceRepository::mapEvidence;

    private final JdbcTemplate jdbcTemplate;

    public EvidenceRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Optional<EvidenceRecord> findById(String evidenceId) {
        List<EvidenceRecord> matches = jdbcTemplate.query(
            SELECT_COLUMNS + " WHERE evidence_id = ?",
            ROW_MAPPER,
            evidenceId
        );
        return matches.stream().findFirst();
    }

    public List<EvidenceRecord> findVisiblePage(
        String userId,
        boolean unrestricted,
        boolean registeredByUser,
        boolean custodianParticipant,
        int limit,
        long offset
    ) {
        return jdbcTemplate.query(
            SELECT_COLUMNS + """
                 AS evidence
                 WHERE (? = 1)
                    OR (? = 1 AND registered_by_user_id = ?)
                    OR (? = 1 AND EXISTS (
                        SELECT 1
                        FROM custody_events AS event
                        WHERE event.evidence_id = evidence.evidence_id
                          AND (
                              event.delivered_by_user_id = ?
                              OR event.received_by_user_id = ?
                          )
                    ))
                 ORDER BY registered_at DESC, evidence_id DESC
                 LIMIT ? OFFSET ?
                """,
            ROW_MAPPER,
            unrestricted ? 1 : 0,
            registeredByUser ? 1 : 0,
            userId,
            custodianParticipant ? 1 : 0,
            userId,
            userId,
            limit,
            offset
        );
    }

    public long countVisible(
        String userId,
        boolean unrestricted,
        boolean registeredByUser,
        boolean custodianParticipant
    ) {
        Long count = jdbcTemplate.queryForObject(
            """
                SELECT COUNT(*)
                FROM evidence
                WHERE (? = 1)
                   OR (? = 1 AND registered_by_user_id = ?)
                   OR (? = 1 AND EXISTS (
                       SELECT 1
                       FROM custody_events AS event
                       WHERE event.evidence_id = evidence.evidence_id
                         AND (
                             event.delivered_by_user_id = ?
                             OR event.received_by_user_id = ?
                         )
                   ))
                """,
            Long.class,
            unrestricted ? 1 : 0,
            registeredByUser ? 1 : 0,
            userId,
            custodianParticipant ? 1 : 0,
            userId,
            userId
        );
        return count == null ? 0 : count;
    }

    public boolean wasRegisteredBy(String evidenceId, String userId) {
        Integer count = jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM evidence WHERE evidence_id = ? AND registered_by_user_id = ?",
            Integer.class,
            evidenceId,
            userId
        );
        return count != null && count > 0;
    }

    public boolean wasCustodyParticipant(String evidenceId, String userId) {
        Integer count = jdbcTemplate.queryForObject(
            """
                SELECT COUNT(*)
                FROM custody_events
                WHERE evidence_id = ?
                  AND (delivered_by_user_id = ? OR received_by_user_id = ?)
                """,
            Integer.class,
            evidenceId,
            userId,
            userId
        );
        return count != null && count > 0;
    }

    public void insert(EvidenceRecord evidence) {
        jdbcTemplate.update(
            """
                INSERT INTO evidence (
                    evidence_id, name, description, original_filename, storage_key,
                    size_bytes, mime_type, hash_algorithm, content_hash,
                    registered_by_user_id, registered_at, initial_chain_version,
                    initial_chain_hash, custody_event_count, custody_head_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
            evidence.evidenceId(),
            evidence.name(),
            evidence.description(),
            evidence.originalFilename(),
            evidence.storageKey(),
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

    private static EvidenceRecord mapEvidence(ResultSet resultSet, int rowNumber) throws SQLException {
        return new EvidenceRecord(
            resultSet.getString("evidence_id"),
            resultSet.getString("name"),
            resultSet.getString("description"),
            resultSet.getString("original_filename"),
            resultSet.getString("storage_key"),
            resultSet.getLong("size_bytes"),
            resultSet.getString("mime_type"),
            resultSet.getString("hash_algorithm"),
            resultSet.getString("content_hash"),
            resultSet.getString("registered_by_user_id"),
            resultSet.getString("registered_at"),
            resultSet.getInt("initial_chain_version"),
            resultSet.getString("initial_chain_hash"),
            resultSet.getLong("custody_event_count"),
            resultSet.getString("custody_head_hash")
        );
    }
}
