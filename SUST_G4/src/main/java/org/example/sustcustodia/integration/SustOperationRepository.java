package org.example.sustcustodia.integration;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class SustOperationRepository {

    private static final String COLUMNS = """
        SELECT operation_id, operation_type, local_tracking_id, target_public_code,
               idempotency_key, request_hash, status, response_http_status,
               response_summary_json, requested_by_user_id, created_at, updated_at
        FROM sust_operations
        """;

    private final JdbcTemplate jdbcTemplate;

    public SustOperationRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public String createRead(
        String operationType,
        String targetPublicCode,
        String requestedByUserId,
        String timestamp
    ) {
        String operationId = UUID.randomUUID().toString();
        jdbcTemplate.update(
            """
                INSERT INTO sust_operations (
                    operation_id, operation_type, target_public_code, status,
                    requested_by_user_id, created_at, updated_at
                ) VALUES (?, ?, ?, 'PENDING', ?, ?, ?)
                """,
            operationId,
            operationType,
            targetPublicCode,
            requestedByUserId,
            timestamp,
            timestamp
        );
        return operationId;
    }

    public String createWrite(
        String operationType,
        String localTrackingId,
        String targetPublicCode,
        String idempotencyKey,
        String requestHash,
        String requestPayloadJson,
        String requestedByUserId,
        String timestamp
    ) {
        String operationId = UUID.randomUUID().toString();
        jdbcTemplate.update(
            """
                INSERT INTO sust_operations (
                    operation_id, operation_type, local_tracking_id, target_public_code,
                    idempotency_key, request_hash, request_payload_json, status,
                    requested_by_user_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?)
                """,
            operationId,
            operationType,
            localTrackingId,
            targetPublicCode,
            idempotencyKey,
            requestHash,
            requestPayloadJson,
            requestedByUserId,
            timestamp,
            timestamp
        );
        return operationId;
    }

    public void associateTracking(String operationId, String localTrackingId) {
        jdbcTemplate.update(
            "UPDATE sust_operations SET local_tracking_id = ? WHERE operation_id = ?",
            localTrackingId,
            operationId
        );
    }

    public void finish(
        String operationId,
        String status,
        Integer responseHttpStatus,
        String summaryJson,
        String timestamp
    ) {
        jdbcTemplate.update(
            """
                UPDATE sust_operations
                SET status = ?, response_http_status = ?, response_summary_json = ?, updated_at = ?
                WHERE operation_id = ?
                """,
            status,
            responseHttpStatus,
            summaryJson,
            timestamp,
            operationId
        );
    }

    public Optional<SustOperationRecord> findById(String operationId) {
        return queryOne(COLUMNS + " WHERE operation_id = ?", operationId);
    }

    public Optional<SustOperationRecord> findByIdempotencyKey(String idempotencyKey) {
        return queryOne(COLUMNS + " WHERE idempotency_key = ?", idempotencyKey);
    }

    private Optional<SustOperationRecord> queryOne(String sql, String key) {
        List<SustOperationRecord> matches = jdbcTemplate.query(
            sql,
            (resultSet, rowNumber) -> new SustOperationRecord(
                resultSet.getString("operation_id"),
                resultSet.getString("operation_type"),
                resultSet.getString("local_tracking_id"),
                resultSet.getString("target_public_code"),
                resultSet.getString("idempotency_key"),
                resultSet.getString("request_hash"),
                resultSet.getString("status"),
                responseHttpStatus(resultSet.getObject("response_http_status")),
                resultSet.getString("response_summary_json"),
                resultSet.getString("requested_by_user_id"),
                resultSet.getString("created_at"),
                resultSet.getString("updated_at")
            ),
            key
        );
        return matches.stream().findFirst();
    }

    private Integer responseHttpStatus(Object value) {
        return value instanceof Number number ? number.intValue() : null;
    }
}
