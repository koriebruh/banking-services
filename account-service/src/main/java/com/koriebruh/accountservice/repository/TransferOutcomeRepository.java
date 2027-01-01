package com.koriebruh.accountservice.repository;

import com.koriebruh.accountservice.entity.TransferOutcome;
import org.springframework.data.r2dbc.repository.R2dbcRepository;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Mono;

import java.util.UUID;

@Repository
public interface TransferOutcomeRepository extends R2dbcRepository<TransferOutcome, UUID> {

    Mono<TransferOutcome> findByReferenceId(String referenceId);
}
