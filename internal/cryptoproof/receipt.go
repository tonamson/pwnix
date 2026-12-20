package cryptoproof

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/impactproof"
)

// NormalizeReceiptStatus maps chain receipt status values to the V5
// canonical "success"/"reverted" vocabulary. Unknown/empty values fail
// closed.
func NormalizeReceiptStatus(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "0x1", "1", "success", "confirmed", "true":
		return "success", nil
	case "0x0", "0", "reverted", "failed", "false":
		return "reverted", nil
	default:
		return "", fmt.Errorf("cryptoproof: invalid receipt status %q", raw)
	}
}

// ValidateReceipt rejects fabricated/default receipts missing block number,
// block hash, status, confirmations or response digest.
func ValidateReceipt(receipt impactproof.TxReceipt) error {
	if err := receipt.Validate(); err != nil {
		return err
	}
	return nil
}

// PollReceipt performs a bounded receipt poll. Attempts <= 0 defaults to 3;
// interval <= 0 defaults to 10ms. ErrReceiptNotFound and receipts with zero
// confirmations are retried; other errors return immediately. At timeout the
// last error/default receipt is returned without fabricating confirmation.
func PollReceipt(ctx context.Context, attempts int, interval time.Duration, fetch func(context.Context) (impactproof.TxReceipt, error)) (impactproof.TxReceipt, error) {
	if attempts <= 0 {
		attempts = 3
	}
	if interval <= 0 {
		interval = 10 * time.Millisecond
	}
	if fetch == nil {
		return impactproof.TxReceipt{}, errors.New("cryptoproof: receipt fetch function is required")
	}
	var last impactproof.TxReceipt
	var lastErr error = impactproof.ErrReceiptNotFound
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return impactproof.TxReceipt{}, ctx.Err()
			case <-timer.C:
			}
		}
		receipt, err := fetch(ctx)
		if err != nil {
			lastErr = err
			if errors.Is(err, impactproof.ErrReceiptNotFound) {
				continue
			}
			return impactproof.TxReceipt{}, err
		}
		last = receipt
		if err := ValidateReceipt(receipt); err != nil {
			return impactproof.TxReceipt{}, err
		}
		if receipt.Confirmations > 0 {
			return receipt, nil
		}
		lastErr = impactproof.ErrReceiptNotFound
	}
	if last.RawResponseSHA256 != "" || last.TxHash != "" {
		return last, lastErr
	}
	return impactproof.TxReceipt{}, lastErr
}
