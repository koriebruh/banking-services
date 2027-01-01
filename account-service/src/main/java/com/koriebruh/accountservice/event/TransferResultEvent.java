package com.koriebruh.accountservice.event;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Published to transfer.results once the outcome of a transfer is committed.
 * Consumed by transfer-service to set the final status. May be delivered more than once,
 * always with the same content for the same reference_id.
 */
public record TransferResultEvent(
        @JsonProperty("reference_id") String referenceId,
        @JsonProperty("status") String status,                 // COMPLETED | FAILED
        @JsonProperty("failure_reason") String failureReason,  // null when COMPLETED
        @JsonProperty("occurred_at") String occurredAt         // ISO-8601, when the outcome was decided
) {
}
