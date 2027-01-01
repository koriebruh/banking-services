package com.koriebruh.accountservice.event;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.koriebruh.accountservice.entity.Account;
import com.koriebruh.accountservice.entity.BalanceLedger;
import com.koriebruh.accountservice.entity.TransferOutcome;
import com.koriebruh.accountservice.repository.AccountRepository;
import com.koriebruh.accountservice.repository.BalanceLedgerRepository;
import com.koriebruh.accountservice.repository.TransferOutcomeRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;

import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Consumes transfer.events from transfer-service. This is where a transfer is decided.
 *
 * Flow per event, steps 1-4 in one database transaction:
 *   1. Lock every account involved, always in account_number order
 *   2. Outcome already stored for this reference_id? Keep it, move nothing
 *   3. Check both accounts; if one check fails nothing moves and the outcome is FAILED
 *   4. Debit + credit + ledger entries + outcome
 *   5. Publish the outcome to transfer.results
 *
 * The method blocks until all of this is done. Any exception reaches the container's error
 * handler (see KafkaConfig), which retries and finally moves the record to the dead letter topic.
 * A redelivery finds the stored outcome and only repeats step 5.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class TransferEventConsumer {

    private static final String EXTERNAL = "EXTERNAL"; // source of a TOP_UP, not an account of this bank
    private static final BigDecimal MAX_BALANCE = new BigDecimal("999999999999999.9999"); // NUMERIC(19,4)
    private static final Duration SETTLE_TIMEOUT = Duration.ofSeconds(30);
    private static final long PUBLISH_TIMEOUT_SECONDS = 30;

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);

    private final AccountRepository accountRepository;
    private final BalanceLedgerRepository balanceLedgerRepository;
    private final TransferOutcomeRepository transferOutcomeRepository;
    private final TransactionalOperator transactionalOperator;
    private final KafkaTemplate<String, byte[]> bytesKafkaTemplate;

    @Value("${app.kafka.topic-produce.transfer-results}")
    private String resultTopic;

    @KafkaListener(
            topics = "${app.kafka.topic-consume.transfer-events}",
            groupId = "account-service",
            containerFactory = "transferEventListenerFactory"
    )
    public void consume(ConsumerRecord<String, byte[]> record) throws Exception {
        TransferEvent event = parse(record.value());
        log.info("Received transfer.event referenceId={}", event.getReferenceId());

        TransferOutcome outcome = settle(event)
                .as(transactionalOperator::transactional)
                .block(SETTLE_TIMEOUT);

        publishResult(event, outcome);
    }

    /**
     * Anything rejected here can never succeed: it goes to the dead letter topic without retries.
     */
    private TransferEvent parse(byte[] value) throws Exception {
        if (value == null) {
            throw new IllegalArgumentException("transfer.event without a value");
        }
        TransferEvent event = MAPPER.readValue(value, TransferEvent.class);
        if (event == null
                || event.getReferenceId() == null || event.getReferenceId().isBlank()
                || event.getSourceAccountNumber() == null
                || event.getTargetAccountNumber() == null
                || event.getSourceAccountNumber().equals(event.getTargetAccountNumber())
                || event.getAmount() == null || event.getAmount().signum() <= 0) {
            throw new IllegalArgumentException("transfer.event is incomplete or invalid");
        }
        return event;
    }

    private Mono<TransferOutcome> settle(TransferEvent event) {
        boolean topUp = EXTERNAL.equals(event.getSourceAccountNumber());
        List<String> numbers = topUp
                ? List.of(event.getTargetAccountNumber())
                : List.of(event.getSourceAccountNumber(), event.getTargetAccountNumber());

        return accountRepository.findAllByAccountNumberInForUpdate(numbers)
                .collectMap(Account::getAccountNumber)
                .flatMap(accounts -> transferOutcomeRepository.findByReferenceId(event.getReferenceId())
                        .doOnNext(o -> log.warn("Duplicate transfer.event skipped referenceId={}", o.getReferenceId()))
                        .switchIfEmpty(Mono.defer(() -> decide(event, topUp, accounts)
                                .flatMap(transferOutcomeRepository::save))));
    }

    private Mono<TransferOutcome> decide(TransferEvent event, boolean topUp, Map<String, Account> accounts) {
        // Ledger entries without an outcome were booked before transfer_outcome existed
        return Mono.zip(
                        balanceLedgerRepository.existsByReferenceId(event.getReferenceId() + ":credit"),
                        balanceLedgerRepository.existsByReferenceId(event.getReferenceId() + ":debit"))
                .flatMap(booked -> {
                    if (booked.getT1()) {
                        return Mono.just(outcome(event, null));
                    }
                    if (booked.getT2()) {
                        return Mono.error(new IllegalArgumentException(
                                "Booked by an earlier version as debit without credit, referenceId=" + event.getReferenceId()));
                    }

                    Account source = accounts.get(event.getSourceAccountNumber());
                    Account target = accounts.get(event.getTargetAccountNumber());
                    String refusal = topUp ? null : refuseDebit(source, event.getAmount());
                    if (refusal == null && (target == null || !target.isOperational())) {
                        refusal = "TARGET_ACCOUNT_NOT_ACTIVE";
                    }
                    if (refusal == null && !fits(target.getBalance().add(event.getAmount()))) {
                        refusal = "TARGET_BALANCE_OUT_OF_RANGE";
                    }
                    if (refusal != null) {
                        log.warn("Transfer refused referenceId={}, reason={}", event.getReferenceId(), refusal);
                        return Mono.just(outcome(event, refusal));
                    }

                    Mono<Void> debit = topUp
                            ? Mono.empty()
                            : post(source, event.getAmount().negate(), event.getReferenceId() + ":debit");
                    return debit
                            .then(post(target, event.getAmount(), event.getReferenceId() + ":credit"))
                            .thenReturn(outcome(event, null));
                });
    }

    private String refuseDebit(Account source, BigDecimal amount) {
        if (source == null || !source.isOperational()) {
            return "SOURCE_ACCOUNT_NOT_ACTIVE";
        }
        if (!source.hasSufficientBalance(amount)) {
            return "INSUFFICIENT_BALANCE";
        }
        return null;
    }

    /**
     * The database rejects anything else on every attempt: too large for the column, or still below zero
     * because the account was overdrawn before V4.
     */
    private boolean fits(BigDecimal balance) {
        return balance.signum() >= 0 && balance.compareTo(MAX_BALANCE) <= 0;
    }

    /**
     * Changes the balance and writes the matching ledger entry. Positive = CREDIT, negative = DEBIT.
     */
    private Mono<Void> post(Account account, BigDecimal amount, String ledgerReference) {
        BigDecimal newBalance = account.getBalance().add(amount);

        BalanceLedger ledger = BalanceLedger.builder()
                .accountId(account.getId())
                .amount(amount)
                .balanceBefore(account.getBalance())
                .balanceAfter(newBalance)
                .referenceId(ledgerReference)
                .createdAt(Instant.now())
                .build();

        return accountRepository.updateBalanceWithOptimisticLock(account.getId(), newBalance, account.getBalance())
                .filter(updatedRows -> updatedRows == 1)
                .switchIfEmpty(Mono.error(() -> new OptimisticLockingFailureException(
                        "Balance changed by someone else, ledgerReference=" + ledgerReference)))
                .then(Mono.defer(() -> balanceLedgerRepository.save(ledger)))
                .then();
    }

    private TransferOutcome outcome(TransferEvent event, String failureReason) {
        return TransferOutcome.builder()
                .referenceId(event.getReferenceId())
                .status(failureReason == null ? TransferOutcome.COMPLETED : TransferOutcome.FAILED)
                .failureReason(failureReason)
                // PostgreSQL keeps microseconds: a redelivery must publish the same value as the first time
                .createdAt(Instant.now().truncatedTo(ChronoUnit.MICROS))
                .build();
    }

    private void publishResult(TransferEvent event, TransferOutcome outcome) throws Exception {
        byte[] payload = MAPPER.writeValueAsBytes(new TransferResultEvent(
                outcome.getReferenceId(),
                outcome.getStatus(),
                outcome.getFailureReason(),
                outcome.getCreatedAt().toString(),
                event.getUserCode(),
                event.getSourceAccountNumber(),
                event.getTargetAccountNumber(),
                event.getAmount().toPlainString(),
                event.getCurrency()));

        bytesKafkaTemplate.send(resultTopic, outcome.getReferenceId(), payload)
                .get(PUBLISH_TIMEOUT_SECONDS, TimeUnit.SECONDS);
    }
}
