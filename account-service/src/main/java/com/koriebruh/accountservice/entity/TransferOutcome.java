package com.koriebruh.accountservice.entity;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Column;
import org.springframework.data.relational.core.mapping.Table;

import java.time.Instant;
import java.util.UUID;

/**
 * Final, immutable result of one transfer event. Exactly one row per reference_id.
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Table("transfer_outcome")
public class TransferOutcome {

    public static final String COMPLETED = "COMPLETED";
    public static final String FAILED = "FAILED";

    @Id
    private UUID id;

    @Column("reference_id")
    private String referenceId;

    @Column("status")
    private String status;

    /**
     * NULL when COMPLETED.
     */
    @Column("failure_reason")
    private String failureReason;

    @Column("created_at")
    private Instant createdAt;
}
