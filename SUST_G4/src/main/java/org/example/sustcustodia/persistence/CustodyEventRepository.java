package org.example.sustcustodia.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class CustodyEventRepository {

    private static final RowMapper<CustodyEventRecord> ROW_MAPPER =
        CustodyEventRepository::mapEvent;

    private final JdbcTemplate jdbcTemplate;

    public CustodyEventRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public void insert(CustodyEventRecord event) {
        jdbcTemplate.update(
            """
                INSERT INTO custody_events (
                    event_id, evidence_id, sequence_no, action, reason,
                    delivered_by_user_id, delivered_by_name_snapshot,
                    received_by_user_id, received_by_name_snapshot,
                    recorded_by_user_id, occurred_at, recorded_at,
                    canonical_version, previous_event_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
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

    public List<CustodyEventRecord> findByEvidenceId(String evidenceId) {
        return jdbcTemplate.query(
            """
                SELECT event_id, evidence_id, sequence_no, action, reason,
                       delivered_by_user_id, delivered_by_name_snapshot,
                       received_by_user_id, received_by_name_snapshot,
                       recorded_by_user_id, occurred_at, recorded_at,
                       canonical_version, previous_event_hash, event_hash
                FROM custody_events
                WHERE evidence_id = ?
                ORDER BY sequence_no ASC
                """,
            ROW_MAPPER,
            evidenceId
        );
    }

    private static CustodyEventRecord mapEvent(ResultSet resultSet, int rowNumber)
        throws SQLException {
        return new CustodyEventRecord(
            resultSet.getString("event_id"),
            resultSet.getString("evidence_id"),
            resultSet.getLong("sequence_no"),
            resultSet.getString("action"),
            resultSet.getString("reason"),
            resultSet.getString("delivered_by_user_id"),
            resultSet.getString("delivered_by_name_snapshot"),
            resultSet.getString("received_by_user_id"),
            resultSet.getString("received_by_name_snapshot"),
            resultSet.getString("recorded_by_user_id"),
            resultSet.getString("occurred_at"),
            resultSet.getString("recorded_at"),
            resultSet.getInt("canonical_version"),
            resultSet.getString("previous_event_hash"),
            resultSet.getString("event_hash")
        );
    }
}
