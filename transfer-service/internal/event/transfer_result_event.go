package event

import "time"

// TransferResultEvent is consumed from Kafka topic: transfer.results
// Published by account-service once it decided a transfer: the money moved, or it did not and never will.
type TransferResultEvent struct {
	ReferenceID   string    `json:"reference_id"`
	Status        string    `json:"status"`         // COMPLETED | FAILED
	FailureReason *string   `json:"failure_reason"` // null when COMPLETED
	OccurredAt    time.Time `json:"occurred_at"`
}
