package com.koriebruh.accountservice.service;

import com.koriebruh.accountservice.BaseIntegrationTest;
import com.koriebruh.accountservice.dto.request.UpdateAccountStatusRequest;
import com.koriebruh.accountservice.entity.Account;
import com.koriebruh.accountservice.entity.enums.AccountStatus;
import com.koriebruh.accountservice.entity.enums.AccountType;
import com.koriebruh.accountservice.repository.AccountRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;
import tools.jackson.databind.json.JsonMapper;

import java.math.BigDecimal;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AccountStatusAndConstraintTest extends BaseIntegrationTest {

    @Autowired
    AccountService accountService;
    @Autowired
    AccountRepository accountRepository;
    @Autowired
    TransactionalOperator tx;

    // #6 — last line of defence
    @Test
    void databaseRejectsANegativeBalance() {
        Account account = save(new BigDecimal("10"), AccountStatus.ACTIVE);

        assertThatThrownBy(() -> accountRepository
                .updateBalanceWithOptimisticLock(account.getId(), new BigDecimal("-0.0001"), account.getBalance())
                .block())
                .isInstanceOf(DataIntegrityViolationException.class)
                .hasMessageContaining("chk_account_balance_not_negative");
    }

    // CLOSED is terminal: an unfreeze that read FROZEN before the close committed must not reopen the account
    @Test
    void unfreezeRunningDuringClose_doesNotReopenTheAccount() throws Exception {
        Account account = save(BigDecimal.ZERO, AccountStatus.FROZEN);
        UpdateAccountStatusRequest unfreeze = JsonMapper.builder().build()
                .readValue("{\"status\":\"ACTIVE\"}", UpdateAccountStatusRequest.class);

        CompletableFuture<?> close = accountRepository.updateStatus(account.getId(), "CLOSED")
                .then(Mono.delay(Duration.ofSeconds(1))) // closed, not yet committed
                .as(tx::transactional).toFuture();
        Thread.sleep(300);
        assertThatThrownBy(() -> accountService
                .updateAccountStatus(account.getAccountNumber(), unfreeze, "ADM-TEST")
                .block(Duration.ofSeconds(10)))
                .hasMessageContaining("not active");
        close.join();

        assertThat(accountRepository.findById(account.getId()).block().getStatus()).isEqualTo(AccountStatus.CLOSED);
    }

    private Account save(BigDecimal balance, AccountStatus status) {
        return accountRepository.save(Account.builder()
                .accountNumber(String.format("%010d",
                        Math.abs(UUID.randomUUID().getMostSignificantBits() % 10_000_000_000L)))
                .userId(UUID.randomUUID()).accountType(AccountType.SAVINGS)
                .balance(balance).currency("IDR").status(status).build()).block();
    }
}
