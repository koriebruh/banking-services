package com.koriebruh.accountservice.event;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Published to transfer.results once the outcome of a transfer is committed.
 * Consumed by transfer-service to set the final status. May be delivered more than once,
 * with the same content when the same transfer.events record is redelivered.
 * The last five fields are copied from that record, so a consumer needs no other source.
 */
public record TransferResultEvent(
        @JsonProperty("reference_id") String referenceId,
        @JsonProperty("status") String status,                 // COMPLETED | FAILED
        @JsonProperty("failure_reason") String failureReason,  // null when COMPLETED
        @JsonProperty("occurred_at") String occurredAt,        // ISO-8601, when the outcome was decided
        @JsonProperty("user_code") String userCode,
        @JsonProperty("source_account_number") String sourceAccountNumber,
        @JsonProperty("target_account_number") String targetAccountNumber,
        @JsonProperty("amount") String amount,                 // JSON string, as in transfer.events
        @JsonProperty("currency") String currency
) {
}
