package com.koriebruh.accountservice.event;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.koriebruh.accountservice.BaseIntegrationTest;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.r2dbc.core.DatabaseClient;

import java.math.BigDecimal;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Through a real broker: what happens to a record when handling it fails, and what is published.
 * A trigger on balance_ledger makes chosen references fail inside the transaction.
 */
class TransferEventKafkaTest extends BaseIntegrationTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static KafkaProducer<String, String> producer;

    @Autowired
    DatabaseClient db;

    @BeforeEach
    void setUp() {
        if (producer == null) {
            producer = new KafkaProducer<>(Map.of("bootstrap.servers", KAFKA.getBootstrapServers()),
                    new StringSerializer(), new StringSerializer());
        }
        // A sequence is not rolled back, so it counts attempts across failed transactions
        sql("DROP TRIGGER IF EXISTS test_fail ON balance_ledger");
        sql("DROP SEQUENCE IF EXISTS test_attempts");
        sql("CREATE SEQUENCE test_attempts");
        sql("""
                CREATE OR REPLACE FUNCTION test_fail() RETURNS trigger AS $$
                BEGIN
                    IF NEW.reference_id LIKE 'broken-%:credit' THEN
                        RAISE EXCEPTION 'injected, permanent';
                    END IF;
                    IF NEW.reference_id LIKE 'flaky-%:credit' AND nextval('test_attempts') <= 2 THEN
                        RAISE EXCEPTION 'injected, temporary';
                    END IF;
                    RETURN NEW;
                END $$ LANGUAGE plpgsql""");
        sql("CREATE TRIGGER test_fail BEFORE INSERT ON balance_ledger FOR EACH ROW EXECUTE FUNCTION test_fail()");
    }

    @AfterAll
    static void close() {
        producer.close();
        producer = null;
    }

    // The old consumer only logged the error; the next record's commit then skipped the failed one for good.
    @Test
    void temporaryFailure_isRetried_andNotSkippedByTheNextRecord() throws Exception {
        String source = account("100");
        String target = account("0");

        send(source, event("flaky-" + UUID.randomUUID(), source, target, "30"));
        send(source, event(UUID.randomUUID().toString(), source, target, "5"));

        awaitBalance(target, "35");
        assertThat(balance(source)).isEqualByComparingTo("65");
    }

    @Test
    void permanentFailure_endsInDeadLetterTopicUnchanged_andMovesNothing() throws Exception {
        String source = account("100");
        String target = account("0");
        String ref = "broken-" + UUID.randomUUID();
        String payload = event(ref, source, target, "30");

        send(source, payload);
        send(source, event(UUID.randomUUID().toString(), source, target, "5"));

        awaitBalance(target, "5"); // the partition is not blocked
        assertThat(balance(source)).isEqualByComparingTo("95");
        assertThat(read("transfer.events.DLT", ref, 1)).containsExactly(payload);
        // Unknown outcome: no result may be announced, neither COMPLETED nor FAILED
        assertThat(read("transfer.results", ref, 1, Duration.ofSeconds(2))).isEmpty();
    }

    @Test
    void unparseableOrInvalidRecord_endsInDeadLetterTopic_andDoesNotBlock() throws Exception {
        String source = account("100");
        String target = account("0");
        String marker = UUID.randomUUID().toString();

        send(source, "{not json " + marker);
        send(source, event(marker + "-negative", target, source, "-50"));
        send(source, event(UUID.randomUUID().toString(), source, target, "5"));

        awaitBalance(target, "5");
        assertThat(balance(source)).isEqualByComparingTo("95");
        assertThat(read("transfer.events.DLT", marker, 2)).hasSize(2);
    }

    @Test
    void refusedTransfer_redeliveredAfterTopUp_staysFailed() throws Exception {
        String source = account("10");
        String target = account("0");
        String ref = UUID.randomUUID().toString();
        String payload = event(ref, source, target, "50");

        send(source, payload);
        assertThat(read("transfer.results", ref, 1)).hasSize(1);

        send("EXTERNAL", event(UUID.randomUUID().toString(), "EXTERNAL", source, "100"));
        awaitBalance(source, "110");
        send(source, payload);

        List<String> results = read("transfer.results", ref, 2);
        assertThat(results).hasSize(2).allSatisfy(json -> {
            JsonNode result = MAPPER.readTree(json);
            assertThat(result.get("status").asText()).isEqualTo("FAILED");
            assertThat(result.get("failure_reason").asText()).isEqualTo("INSUFFICIENT_BALANCE");
        });
        assertThat(balance(source)).isEqualByComparingTo("110");
        assertThat(balance(target)).isEqualByComparingTo("0");
    }

    @Test
    void bookedTransfer_redelivered_isAnnouncedAgainButBookedOnce() throws Exception {
        String source = account("100");
        String target = account("0");
        String ref = UUID.randomUUID().toString();

        send(source, event(ref, source, target, "40"));
        send(source, event(ref, source, target, "40"));

        assertThat(read("transfer.results", ref, 2)).hasSize(2)
                .allSatisfy(json -> assertThat(MAPPER.readTree(json).get("status").asText()).isEqualTo("COMPLETED"));
        assertThat(balance(source)).isEqualByComparingTo("60");
        assertThat(balance(target)).isEqualByComparingTo("40");
    }

    // notification-service has no database: every result must be usable alone, and a redelivery must not differ
    @Test
    void result_carriesTheTransferFields_andIsIdenticalOnRedelivery() throws Exception {
        String source = account("100");
        String target = account("0");
        for (String[] expected : new String[][]{{"40.50", "COMPLETED", null}, {"500", "FAILED", "INSUFFICIENT_BALANCE"}}) {
            String ref = UUID.randomUUID().toString();
            String payload = event(ref, source, target, expected[0]);
            send(source, payload);
            send(source, payload);

            List<String> results = read("transfer.results", ref, 2);
            assertThat(results).hasSize(2);
            assertThat(results.get(1)).isEqualTo(results.get(0));

            JsonNode result = MAPPER.readTree(results.get(0));
            JsonNode sent = MAPPER.readTree(payload);
            for (String field : List.of("reference_id", "user_code", "source_account_number",
                    "target_account_number", "amount", "currency")) {
                assertThat(result.get(field)).as(field).isEqualTo(sent.get(field)); // amount stays a JSON string
            }
            assertThat(result.get("status").asText()).isEqualTo(expected[1]);
            assertThat(result.get("failure_reason").textValue()).isEqualTo(expected[2]);
            assertThat(result.get("occurred_at").isTextual()).isTrue();
            assertThat(result.size()).isEqualTo(9);
        }
    }

    // ------------------------------------------------------------------ helpers

    private String event(String ref, String source, String target, String amount) throws Exception {
        // Same shape as transfer-service: amount is a JSON string
        return MAPPER.writeValueAsString(Map.of("user_code", "USR-TEST", "reference_id", ref,
                "source_account_number", source, "target_account_number", target,
                "amount", amount, "currency", "IDR", "occurred_at", "2026-01-01T00:00:00Z"));
    }

    private void send(String key, String value) throws Exception {
        producer.send(new ProducerRecord<>("transfer.events", key, value)).get();
    }

    private List<String> read(String topic, String containing, int expected) {
        return read(topic, containing, expected, Duration.ofSeconds(20));
    }

    /** Reads the topic from the start until {@code expected} matching records were seen or time is up. */
    private List<String> read(String topic, String containing, int expected, Duration atMost) {
        List<String> found = new ArrayList<>();
        try (KafkaConsumer<String, String> reader = new KafkaConsumer<>(
                Map.of("bootstrap.servers", KAFKA.getBootstrapServers(), "group.id", UUID.randomUUID().toString(),
                        "auto.offset.reset", "earliest", "metadata.max.age.ms", "500"),
                new StringDeserializer(), new StringDeserializer())) {
            reader.subscribe(List.of(topic));
            long end = System.nanoTime() + atMost.toNanos();
            while (found.size() < expected && System.nanoTime() < end) {
                for (ConsumerRecord<String, String> r : reader.poll(Duration.ofMillis(200))) {
                    if (r.value().contains(containing)) {
                        found.add(r.value());
                    }
                }
            }
        }
        return found;
    }

    private void awaitBalance(String number, String expected) throws Exception {
        long end = System.nanoTime() + Duration.ofSeconds(30).toNanos();
        while (balance(number).compareTo(new BigDecimal(expected)) != 0 && System.nanoTime() < end) {
            Thread.sleep(50);
        }
        assertThat(balance(number)).isEqualByComparingTo(expected);
    }

    private String account(String balance) {
        String number = String.format("%010d", Math.abs(UUID.randomUUID().getMostSignificantBits() % 10_000_000_000L));
        sql("INSERT INTO account (account_number, user_id, account_type, balance) "
                + "VALUES ('" + number + "', gen_random_uuid(), 'SAVINGS', " + balance + ")");
        return number;
    }

    private BigDecimal balance(String number) {
        return (BigDecimal) db.sql("SELECT balance FROM account WHERE account_number = :n").bind("n", number)
                .fetch().one().block(Duration.ofSeconds(5)).get("balance");
    }

    private void sql(String sql) {
        db.sql(sql).then().block(Duration.ofSeconds(5));
    }
}
