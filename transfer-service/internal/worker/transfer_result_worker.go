package worker

import (
	"context"
	"encoding/json"
	"time"

	"golang-clean-architecture/internal/entity"
	"golang-clean-architecture/internal/event"
	"golang-clean-architecture/internal/repository"

	"github.com/IBM/sarama"
	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
)

const (
	resultRetryDelay = time.Second
	resultDBTimeout  = 10 * time.Second
)

// TransferResultWorker sets the final status of a transfer from the result account-service publishes.
// A message is marked only after the database accepted it, so it can arrive more than once.
type TransferResultWorker struct {
	DB                 *gorm.DB
	Log                *logrus.Logger
	Group              sarama.ConsumerGroup
	TransferRepository *repository.TransferRepository
	Topic              string
}

func NewTransferResultWorker(db *gorm.DB, log *logrus.Logger, group sarama.ConsumerGroup, repo *repository.TransferRepository, topic string) *TransferResultWorker {
	return &TransferResultWorker{DB: db, Log: log, Group: group, TransferRepository: repo, Topic: topic}
}

func (w *TransferResultWorker) Start(ctx context.Context) {
	w.Log.Infof("Starting Transfer Result Worker topic=%s", w.Topic)

	go func() {
		// Consume returns on every rebalance and has to be called again
		for ctx.Err() == nil {
			if err := w.Group.Consume(ctx, []string{w.Topic}, w); err != nil && ctx.Err() == nil {
				w.Log.Errorf("TransferResultWorker: consume failed: %v", err)
				wait(ctx, resultRetryDelay)
			}
		}
	}()
}

func (w *TransferResultWorker) Setup(sarama.ConsumerGroupSession) error   { return nil }
func (w *TransferResultWorker) Cleanup(sarama.ConsumerGroupSession) error { return nil }

func (w *TransferResultWorker) ConsumeClaim(session sarama.ConsumerGroupSession, claim sarama.ConsumerGroupClaim) error {
	ctx := session.Context()
	for msg := range claim.Messages() {
		// Only a database error gets here: every later message would fail as well, so wait instead of skipping
		for {
			err := w.apply(ctx, msg)
			if err == nil {
				break
			}
			if ctx.Err() != nil {
				return nil // not marked: the next owner of the partition gets it again
			}
			w.Log.Errorf("TransferResultWorker: will retry partition=%d offset=%d: %v", msg.Partition, msg.Offset, err)
			wait(ctx, resultRetryDelay)
		}
		session.MarkMessage(msg, "")
	}
	return nil
}

func (w *TransferResultWorker) apply(ctx context.Context, msg *sarama.ConsumerMessage) error {
	var result event.TransferResultEvent
	err := json.Unmarshal(msg.Value, &result)
	status := entity.TransferStatus(result.Status)
	if err != nil || result.ReferenceID == "" ||
		(status != entity.TransferStatusCompleted && status != entity.TransferStatusFailed) {
		// Retrying cannot help. The transfer stays PROCESSING and the message stays in the topic.
		w.Log.Errorf("TransferResultWorker: unusable result partition=%d offset=%d: %v", msg.Partition, msg.Offset, err)
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, resultDBTimeout)
	defer cancel()

	changed, err := w.TransferRepository.ApplyResult(w.DB.WithContext(ctx), result.ReferenceID, status, result.FailureReason, result.OccurredAt)
	if err != nil {
		return err
	}
	if !changed {
		// Normal for a redelivery. Anything else needs a human, so show the status the transfer has.
		var current []string
		if err := w.DB.WithContext(ctx).Model(&entity.Transfer{}).
			Where("reference_id = ?", result.ReferenceID).Pluck("status", &current).Error; err != nil {
			return err
		}
		if len(current) == 1 && current[0] == result.Status {
			w.Log.Debugf("TransferResultWorker: duplicate result skipped referenceId=%s", result.ReferenceID)
		} else {
			w.Log.Errorf("TransferResultWorker: result %s does not fit referenceId=%s with status %v", status, result.ReferenceID, current)
		}
	}
	return nil
}

func wait(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
