package com.koriebruh.accountservice.event;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.koriebruh.accountservice.BaseIntegrationTest;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.r2dbc.core.DatabaseClient;

import java.math.BigDecimal;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Calls the listener method directly, from many threads where needed, against a real PostgreSQL:
 * that is what several partitions and several replicas do to the rows.
 */
class TransferEventConsumerTest extends BaseIntegrationTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    TransferEventConsumer consumer;
    @Autowired
    DatabaseClient db;

    // #7 — credit without debit
    @Test
    void sourceNotActive_nothingMoves() throws Exception {
        for (String status : List.of("FROZEN", "CLOSED")) {
            String source = account("100", status);
            String target = account("0", "ACTIVE");

            deliver(ref(), source, target, "40");

            assertThat(balance(source)).as(status).isEqualByComparingTo("100");
            assertThat(balance(target)).as(status).isEqualByComparingTo("0");
            assertThat(ledgerSum(target)).isEqualByComparingTo("0");
        }
    }

    // #7 — the other half: debit without credit
    @Test
    void targetMissingOrNotActive_nothingMoves() throws Exception {
        String source = account("100", "ACTIVE");
        for (String target : List.of("0000000000", account("0", "CLOSED"), account("0", "FROZEN"))) {
            deliver(ref(), source, target, "40");
            assertThat(balance(source)).isEqualByComparingTo("100");
            assertThat(ledgerSum(source)).isEqualByComparingTo("0");
        }
    }

    // #7 — lost update
    @Test
    void manyTransfersToOneAccountAtOnce_balanceEqualsLedger() throws Exception {
        String target = account("0", "ACTIVE");
        List<Callable<Void>> jobs = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            String source = account("10", "ACTIVE");
            jobs.add(() -> deliver(ref(), source, target, "10"));
        }

        runAtOnce(jobs);

        assertThat(balance(target)).isEqualByComparingTo("400");
        assertThat(ledgerSum(target)).isEqualByComparingTo("400");
    }

    // #7 — lock order
    @Test
    void oppositeTransfersAtOnce_doNotDeadlock() throws Exception {
        String a = account("1000", "ACTIVE");
        String b = account("1000", "ACTIVE");
        List<Callable<Void>> jobs = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            boolean forward = i % 2 == 0;
            jobs.add(() -> deliver(ref(), forward ? a : b, forward ? b : a, forward ? "3" : "1"));
        }

        runAtOnce(jobs);

        assertThat(balance(a)).isEqualByComparingTo("960");
        assertThat(balance(b)).isEqualByComparingTo("1040");
        assertThat(ledgerSum(a)).isEqualByComparingTo("-40");
        assertThat(ledgerSum(b)).isEqualByComparingTo("40");
    }

    // #6 — two confirmed transfers that together exceed the balance
    @Test
    void twoTransfersOverTheBalanceAtOnce_exactlyOneGoesThrough() throws Exception {
        String source = account("100", "ACTIVE");
        String target = account("0", "ACTIVE");

        runAtOnce(List.of(
                () -> deliver(ref(), source, target, "100"),
                () -> deliver(ref(), source, target, "100")));

        assertThat(balance(source)).isEqualByComparingTo("0");
        assertThat(balance(target)).isEqualByComparingTo("100");
        assertThat(ledgerSum(source)).isEqualByComparingTo("-100");
    }

    @Test
    void sameEventManyTimesAtOnce_movesMoneyOnce() throws Exception {
        String source = account("100", "ACTIVE");
        String target = account("0", "ACTIVE");
        String ref = ref();
        List<Callable<Void>> jobs = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            jobs.add(() -> {
                try {
                    return deliver(ref, source, target, "10");
                } catch (Exception lostTheRace) {
                    return deliver(ref, source, target, "10"); // what the error handler does
                }
            });
        }

        runAtOnce(jobs);

        assertThat(balance(source)).isEqualByComparingTo("90");
        assertThat(balance(target)).isEqualByComparingTo("10");
    }

    // A balance the column or the CHECK cannot hold fails on every attempt: refuse it, do not retry it for minutes
    @Test
    void receiverBalanceWouldNotFit_isRefused() throws Exception {
        String full = account("999999999999999.9999", "ACTIVE");
        String ref = ref();
        deliver(ref, "EXTERNAL", full, "1");
        assertThat(outcome(ref)).isEqualTo("FAILED TARGET_BALANCE_OUT_OF_RANGE");
        assertThat(balance(full)).isEqualByComparingTo("999999999999999.9999");
    }

    @Test
    void receiverStillNegativeFromBeforeV4_isRefused_untilACreditCoversIt() throws Exception {
        sql("ALTER TABLE account DROP CONSTRAINT chk_account_balance_not_negative");
        String negative = account("-50", "ACTIVE");
        sql("ALTER TABLE account ADD CONSTRAINT chk_account_balance_not_negative CHECK (balance >= 0) NOT VALID");

        String tooSmall = ref();
        deliver(tooSmall, "EXTERNAL", negative, "20");
        assertThat(outcome(tooSmall)).isEqualTo("FAILED TARGET_BALANCE_OUT_OF_RANGE");
        assertThat(balance(negative)).isEqualByComparingTo("-50");

        deliver(ref(), "EXTERNAL", negative, "60");
        assertThat(balance(negative)).isEqualByComparingTo("10");
    }

    // Booked by the previous version, which did not store an outcome
    @Test
    void eventBookedBeforeOutcomesExisted_isNotBookedAgain() throws Exception {
        String source = account("100", "ACTIVE");
        String target = account("0", "ACTIVE");

        String booked = ref();
        ledger(source, booked + ":debit", "-40");
        ledger(target, booked + ":credit", "40");
        deliver(booked, source, target, "40");
        assertThat(outcome(booked)).isEqualTo("COMPLETED null");

        // Debit without credit: the money did move, so this must not be reported as FAILED. A human decides.
        String half = ref();
        ledger(source, half + ":debit", "-40");
        assertThatThrownBy(() -> deliver(half, source, "0000000000", "40")).hasMessageContaining("debit without credit");
        assertThat(outcome(half)).isNull();
        assertThat(balance(source)).isEqualByComparingTo("100");
        assertThat(balance(target)).isEqualByComparingTo("0");
    }

    // ------------------------------------------------------------------ helpers

    private Void deliver(String ref, String source, String target, String amount) throws Exception {
        TransferEvent event = TransferEvent.builder().userCode("USR-TEST").referenceId(ref)
                .sourceAccountNumber(source).targetAccountNumber(target)
                .amount(new BigDecimal(amount)).currency("IDR").build();
        consumer.consume(new ConsumerRecord<>("transfer.events", 0, 0, source, MAPPER.writeValueAsBytes(event)));
        return null;
    }

    private static void runAtOnce(List<Callable<Void>> jobs) throws Exception {
        try (ExecutorService pool = Executors.newFixedThreadPool(Math.min(jobs.size(), 16))) {
            for (Future<Void> f : pool.invokeAll(jobs, 60, TimeUnit.SECONDS)) {
                f.get();
            }
        }
    }

    private void sql(String sql) {
        db.sql(sql).then().block(Duration.ofSeconds(5));
    }

    private void ledger(String number, String reference, String amount) {
        sql("INSERT INTO balance_ledger (account_id, amount, balance_before, balance_after, reference_id) "
                + "SELECT id, " + amount + ", 0, 0, '" + reference + "' FROM account WHERE account_number = '" + number + "'");
    }

    private String outcome(String ref) {
        return db.sql("SELECT status, failure_reason FROM transfer_outcome WHERE reference_id = :r").bind("r", ref)
                .map(row -> row.get("status") + " " + row.get("failure_reason")).one().block(Duration.ofSeconds(5));
    }

    static String ref() {
        return UUID.randomUUID().toString();
    }

    String account(String balance, String status) {
        String number = String.format("%010d", Math.abs(UUID.randomUUID().getMostSignificantBits() % 10_000_000_000L));
        db.sql("INSERT INTO account (account_number, user_id, account_type, balance, status) "
                        + "VALUES (:n, gen_random_uuid(), 'SAVINGS', :b, :s)")
                .bind("n", number).bind("b", new BigDecimal(balance)).bind("s", status)
                .then().block(Duration.ofSeconds(5));
        return number;
    }

    BigDecimal balance(String number) {
        return one("SELECT balance AS v FROM account WHERE account_number = :n", number);
    }

    BigDecimal ledgerSum(String number) {
        return one("SELECT COALESCE(SUM(l.amount), 0) AS v FROM balance_ledger l "
                + "JOIN account a ON a.id = l.account_id WHERE a.account_number = :n", number);
    }

    private BigDecimal one(String sql, String number) {
        Map<String, Object> row = db.sql(sql).bind("n", number).fetch().one().block(Duration.ofSeconds(5));
        return (BigDecimal) row.get("v");
    }
}
