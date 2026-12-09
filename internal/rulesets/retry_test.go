package rulesets

import (
	"context"
	"errors"
	"testing"
	"time"
)

func init() { retryDelay = time.Millisecond }

func TestFetchRetry(t *testing.T) {
	calls := 0
	body, err := fetchRetry(context.Background(), func(context.Context, string) ([]byte, error) {
		if calls++; calls < 3 {
			return nil, errors.New("TLS handshake timeout")
		}
		return []byte("ok"), nil
	}, "u")
	if err != nil || string(body) != "ok" || calls != 3 {
		t.Fatalf("body=%q err=%v calls=%d", body, err, calls)
	}
	calls = 0
	if _, err := fetchRetry(context.Background(), func(context.Context, string) ([]byte, error) { calls++; return nil, errors.New("x") }, "u"); err == nil || calls != 3 {
		t.Fatalf("ждали ошибку после 3 попыток, calls=%d err=%v", calls, err)
	}
}
