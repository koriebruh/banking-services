package test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	httpdelivery "golang-clean-architecture/internal/delivery/http"
	"golang-clean-architecture/internal/entity"
	"golang-clean-architecture/internal/model"
	"golang-clean-architecture/internal/shared/exception"
	"golang-clean-architecture/internal/usecase"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/shopspring/decimal"
)

func initiateRequest(source, target string) *model.InitiateTransferRequest {
	return &model.InitiateTransferRequest{
		IdempotencyKey: uuid.NewString(), SourceAccountNumber: source, TargetAccountNumber: target,
		Amount: decimal.NewFromInt(50), SourceCurrency: "IDR", TargetCurrency: "IDR",
	}
}

func saveTransfer(t *testing.T, user uuid.UUID, source, target string, status entity.TransferStatus) *entity.Transfer {
	t.Helper()
	tr := initiateRequest(source, target).ToEntity(user)
	tr.Status = status
	if err := db.Create(tr).Error; err != nil {
		t.Fatal(err)
	}
	return tr
}

// #4
func TestInitiate_OnlyFromOwnAccount(t *testing.T) {
	alice, bob := uuid.New(), uuid.New()
	alices, bobs, unknownOwner, missing := number(), number(), number(), number()
	uc := newUseCase(t, map[string]account{
		alices:       {alice.String(), "ACTIVE"},
		bobs:         {bob.String(), "ACTIVE"},
		unknownOwner: {"", "ACTIVE"},
	})

	for name, source := range map[string]string{
		"someone else's account": bobs,
		"account without owner":  unknownOwner,
		"account does not exist": missing,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := uc.Initiate(context.Background(), alice, initiateRequest(source, alices))
			if !errors.Is(err, exception.ErrAccountNotFound) {
				t.Errorf("error = %v, want %v", err, exception.ErrAccountNotFound)
			}
			if n := count(t, "SELECT count(*) FROM transfer WHERE source_account_number = ?", source); n != 0 {
				t.Errorf("%d transfer(s) stored, want 0", n)
			}
		})
	}

	t.Run("own account", func(t *testing.T) {
		resp, err := uc.Initiate(context.Background(), alice, initiateRequest(alices, bobs))
		if err != nil || resp.Status != "PENDING" {
			t.Fatalf("resp = %+v, err = %v, want PENDING", resp, err)
		}
	})
}

// #4: a transfer that was created before Initiate checked the owner can still be waiting for its confirm.
func TestConfirm_RefusesPendingTransferFromSomeoneElsesAccount(t *testing.T) {
	alice, bob := uuid.New(), uuid.New()
	alices, bobs := number(), number()
	uc := newUseCase(t, map[string]account{alices: {alice.String(), "ACTIVE"}, bobs: {bob.String(), "ACTIVE"}})
	tr := saveTransfer(t, alice, bobs, alices, entity.TransferStatusPending)

	if _, err := uc.Confirm(context.Background(), alice, tr.ReferenceID, "USR-A"); !errors.Is(err, exception.ErrAccountNotFound) {
		t.Errorf("error = %v, want %v", err, exception.ErrAccountNotFound)
	}
	if n := count(t, "SELECT count(*) FROM outbox_events WHERE payload LIKE ?", "%"+tr.ReferenceID+"%"); n != 0 {
		t.Errorf("%d event(s) in the outbox, want 0", n)
	}
	if n := count(t, "SELECT count(*) FROM transfer WHERE reference_id = ? AND status = 'PENDING'", tr.ReferenceID); n != 1 {
		t.Error("transfer did not stay PENDING")
	}
}

// #5
func TestAccountHistory_OnlyForOwner(t *testing.T) {
	alice, bob := uuid.New(), uuid.New()
	alices, bobs, unknownOwner := number(), number(), number()
	uc := newUseCase(t, map[string]account{
		alices:       {alice.String(), "CLOSED"}, // the owner keeps access to the history of a closed account
		bobs:         {bob.String(), "ACTIVE"},
		unknownOwner: {"", "ACTIVE"},
	})
	done := saveTransfer(t, alice, alices, bobs, entity.TransferStatusCompleted)
	saveTransfer(t, alice, alices, bobs, entity.TransferStatusProcessing) // not booked, not history
	saveTransfer(t, alice, unknownOwner, bobs, entity.TransferStatusCompleted)

	resp, err := uc.GetAccountHistory(context.Background(), alice, alices, &model.TransferQueryParams{Size: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data) != 1 || resp.Data[0].ReferenceID != done.ReferenceID || resp.Data[0].Direction != "DEBIT" {
		t.Errorf("own history = %+v, want only %s", resp.Data, done.ReferenceID)
	}

	for name, acc := range map[string]string{"someone else's": bobs, "without owner": unknownOwner, "missing": number()} {
		if resp, err := uc.GetAccountHistory(context.Background(), alice, acc, &model.TransferQueryParams{Size: 20}); !errors.Is(err, exception.ErrAccountNotFound) {
			t.Errorf("%s account: resp = %+v, error = %v, want %v", name, resp, err, exception.ErrAccountNotFound)
		}
	}
}

// #4, #5: over HTTP the two cases must be indistinguishable, or account numbers can be probed.
func TestForeignAndMissingAccountAnswerTheSame(t *testing.T) {
	alice := uuid.New()
	alices, bobs, missing := number(), number(), number()
	uc := newUseCase(t, map[string]account{alices: {alice.String(), "ACTIVE"}, bobs: {uuid.NewString(), "FROZEN"}})
	app := newApp(uc, alice)

	for name, request := range map[string]func(acc string) (int, string){
		"initiate": func(acc string) (int, string) {
			return call(t, app, "POST", "/transfers",
				`{"source_account_number":"`+acc+`","target_account_number":"`+alices+`","amount":"1","source_currency":"IDR","target_currency":"IDR"}`)
		},
		"history": func(acc string) (int, string) { return call(t, app, "GET", "/history/"+acc, "") },
	} {
		foreignCode, foreignMsg := request(bobs)
		missingCode, missingMsg := request(missing)
		if foreignCode != 422 || foreignCode != missingCode || foreignMsg != missingMsg {
			t.Errorf("%s: foreign = %d %q, missing = %d %q, want the same 422", name, foreignCode, foreignMsg, missingCode, missingMsg)
		}
	}
}

func newApp(uc *usecase.TransferUseCase, user uuid.UUID) *fiber.App {
	c := httpdelivery.NewTransferController(log, uc)
	app := fiber.New()
	app.Use(func(ctx *fiber.Ctx) error { // what the JWT middleware does after checking the token
		ctx.Locals("userId", user)
		return ctx.Next()
	})
	app.Post("/transfers", c.Initiate)
	app.Get("/history/:accountNumber", c.GetAccountHistory)
	return app
}

func call(t *testing.T, app *fiber.App, method, path, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Idempotency-Key", uuid.NewString())
	resp, err := app.Test(req, int(10*time.Second/time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	var parsed struct{ Message string }
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return resp.StatusCode, parsed.Message
}
