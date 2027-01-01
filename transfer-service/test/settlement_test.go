package test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang-clean-architecture/internal/config"
	"golang-clean-architecture/internal/entity"
	"golang-clean-architecture/internal/model"
	"golang-clean-architecture/internal/repository"
	"golang-clean-architecture/internal/worker"

	"github.com/IBM/sarama"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
	"github.com/spf13/viper"
)

// #6: the money has not moved yet when the user confirms, so the transfer may not say COMPLETED.
func TestConfirmAndTopUp_AreProcessingUntilTheMoneyMoved(t *testing.T) {
	alice := uuid.New()
	alices, other := number(), number()
	uc := newUseCase(t, map[string]account{alices: {alice.String(), "ACTIVE"}, other: {uuid.NewString(), "ACTIVE"}})

	tr := saveTransfer(t, alice, alices, other, entity.TransferStatusPending)
	confirmed, err := uc.Confirm(context.Background(), alice, tr.ReferenceID, "USR-A")
	if err != nil {
		t.Fatal(err)
	}
	if confirmed.Status != "PROCESSING" || confirmed.SettledAt != nil {
		t.Errorf("confirm = %+v, want PROCESSING and not settled", confirmed)
	}

	topUp, err := uc.TopUp(context.Background(), alice, &model.TopUpRequest{IdempotencyKey: uuid.NewString(),
		TargetAccountNumber: alices, Amount: decimal.NewFromInt(10), Currency: "IDR"}, "USR-A")
	if err != nil {
		t.Fatal(err)
	}
	if topUp.Status != "PROCESSING" || topUp.SettledAt != nil {
		t.Errorf("top-up = %+v, want PROCESSING and not settled", topUp)
	}

	for _, ref := range []string{tr.ReferenceID, topUp.ReferenceID} {
		if n := count(t, "SELECT count(*) FROM transfer WHERE reference_id = ? AND status = 'PROCESSING' AND settled_at IS NULL", ref); n != 1 {
			t.Errorf("%s is not stored as PROCESSING without settled_at", ref)
		}
		if n := count(t, "SELECT count(*) FROM outbox_events WHERE payload LIKE ?", "%"+ref+"%"); n != 1 {
			t.Errorf("%d outbox event(s) for %s, want 1", n, ref)
		}
	}
}

func TestConfirm_ManyTimesAtOnce_SendsOneEvent(t *testing.T) {
	alice := uuid.New()
	alices, other := number(), number()
	uc := newUseCase(t, map[string]account{alices: {alice.String(), "ACTIVE"}, other: {uuid.NewString(), "ACTIVE"}})
	tr := saveTransfer(t, alice, alices, other, entity.TransferStatusPending)

	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := uc.Confirm(context.Background(), alice, tr.ReferenceID, "USR-A"); err == nil {
				ok.Add(1)
			}
		})
	}
	wg.Wait()

	if n := count(t, "SELECT count(*) FROM outbox_events WHERE payload LIKE ?", "%"+tr.ReferenceID+"%"); n != 1 || ok.Load() != 1 {
		t.Errorf("%d event(s), %d successful confirm(s), want 1 and 1", n, ok.Load())
	}
}

// #6: results from account-service, through a real broker.
func TestTransferResults(t *testing.T) {
	topic := "results-" + uuid.NewString()
	send := startResultWorker(t, topic)
	user := uuid.New()
	newTransfer := func(s entity.TransferStatus) string {
		return saveTransfer(t, user, number(), number(), s).ReferenceID
	}
	// The fields after occurred_at are for other consumers and must be ignored here
	completed := func(ref string) string {
		return fmt.Sprintf(`{"reference_id":%q,"status":"COMPLETED","failure_reason":null,"occurred_at":"2026-05-01T10:00:00.123456Z","user_code":"USR-A","source_account_number":"1","target_account_number":"2","amount":"40.50","currency":"IDR"}`, ref)
	}
	failed := func(ref string) string {
		return fmt.Sprintf(`{"reference_id":%q,"status":"FAILED","failure_reason":"INSUFFICIENT_BALANCE","occurred_at":"2026-05-01T10:00:00Z","user_code":"USR-A","source_account_number":"1","target_account_number":"2","amount":"40.50","currency":"IDR"}`, ref)
	}

	t.Run("completed, delivered twice", func(t *testing.T) {
		ref := newTransfer(entity.TransferStatusProcessing)
		send(completed(ref))
		send(completed(ref))
		got := awaitStatus(t, ref, entity.TransferStatusCompleted)
		if got.SettledAt == nil || !got.SettledAt.Equal(time.Date(2026, 5, 1, 10, 0, 0, 123456000, time.UTC)) {
			t.Errorf("settled_at = %v, want the time the money moved", got.SettledAt)
		}
	})

	t.Run("refused: the user sees FAILED and why", func(t *testing.T) {
		ref := newTransfer(entity.TransferStatusProcessing)
		send(failed(ref))
		awaitStatus(t, ref, entity.TransferStatusFailed)
		detail, err := newUseCase(t, nil).GetDetail(context.Background(), user, ref)
		if err != nil {
			t.Fatal(err)
		}
		if detail.FailureReason == nil || *detail.FailureReason != "INSUFFICIENT_BALANCE" || detail.SettledAt != nil {
			t.Errorf("detail = %+v, want INSUFFICIENT_BALANCE and no settled_at", detail)
		}
	})

	t.Run("marked COMPLETED by the previous version, then refused", func(t *testing.T) {
		ref := newTransfer(entity.TransferStatusCompleted)
		send(failed(ref))
		awaitStatus(t, ref, entity.TransferStatusFailed)
	})

	t.Run("FAILED is final, PENDING is not touched", func(t *testing.T) {
		cancelled, pending := newTransfer(entity.TransferStatusFailed), newTransfer(entity.TransferStatusPending)
		marker := newTransfer(entity.TransferStatusProcessing)
		send(completed(cancelled))
		send(completed(pending))
		send(completed(marker)) // one partition: once this one is done, the others were handled
		awaitStatus(t, marker, entity.TransferStatusCompleted)
		awaitStatus(t, cancelled, entity.TransferStatusFailed)
		awaitStatus(t, pending, entity.TransferStatusPending)
	})

	t.Run("unusable messages do not block the topic", func(t *testing.T) {
		ref := newTransfer(entity.TransferStatusProcessing)
		send(`{not json`)
		send(``)
		send(`{"reference_id":"` + ref + `","status":"REVERSED"}`)
		send(completed(uuid.NewString())) // unknown transfer
		send(completed(ref))
		awaitStatus(t, ref, entity.TransferStatusCompleted)
	})

	t.Run("database error: retried, not skipped", func(t *testing.T) {
		first, second := newTransfer(entity.TransferStatusProcessing), newTransfer(entity.TransferStatusProcessing)
		mustExec(t, "ALTER TABLE transfer RENAME TO transfer_gone")
		send(completed(first))
		send(completed(second))
		time.Sleep(1500 * time.Millisecond)
		mustExec(t, "ALTER TABLE transfer_gone RENAME TO transfer")
		awaitStatus(t, first, entity.TransferStatusCompleted)
		awaitStatus(t, second, entity.TransferStatusCompleted)
	})
}

func startResultWorker(t *testing.T, topic string) (send func(string)) {
	t.Helper()
	cfg := viper.New()
	cfg.Set("kafka.bootstrap.servers", broker)
	cfg.Set("kafka.group.id", "transfer-service-"+topic)
	cfg.Set("kafka.consumer.topic", topic)

	// cp-kafka needs a few seconds after "docker run"
	waitFor("kafka", func() error {
		client, err := sarama.NewClient([]string{broker}, sarama.NewConfig())
		if err == nil {
			client.Close()
		}
		return err
	})
	producer := config.NewKafkaProducer(cfg, log)
	group := config.NewKafkaConsumerGroup(cfg, log)
	ctx, cancel := context.WithCancel(context.Background())
	worker.NewTransferResultWorker(db, log, group, repository.NewTransferRepository(log), topic).Start(ctx)
	t.Cleanup(func() { cancel(); group.Close(); producer.Close() })

	return func(value string) {
		if _, _, err := producer.SendMessage(&sarama.ProducerMessage{Topic: topic, Value: sarama.StringEncoder(value)}); err != nil {
			t.Fatal(err)
		}
	}
}

func awaitStatus(t *testing.T, ref string, want entity.TransferStatus) *entity.Transfer {
	t.Helper()
	var got *entity.Transfer
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		var err error
		if got, err = repository.NewTransferRepository(log).FindByReferenceID(db, ref); err == nil && got.Status == want {
			return got
		}
	}
	t.Fatalf("transfer %s is %s, want %s", ref, got.Status, want)
	return nil
}

func mustExec(t *testing.T, sql string) {
	t.Helper()
	if err := db.Exec(sql).Error; err != nil {
		t.Fatal(err)
	}
}
