package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"time"
)

// Sign returns the generic-webhook signature headers. The signed string is
// "<unix timestamp>.<body>", so a captured request cannot be replayed with a
// fresh timestamp. Receivers should reject timestamps older than 5 minutes.
func Sign(secret string, now time.Time, body []byte) http.Header {
	t := strconv.FormatInt(now.Unix(), 10)
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(t + "."))
	m.Write(body)
	h := http.Header{}
	h.Set("X-Dune-Timestamp", t)
	h.Set("X-Dune-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
	return h
}

// Verify checks a signature; it is what receivers implement.
func Verify(secret, timestamp, signature string, body []byte, now time.Time, skew time.Duration) bool {
	t, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || now.Sub(time.Unix(t, 0)).Abs() > skew {
		return false
	}
	want := Sign(secret, time.Unix(t, 0), body).Get("X-Dune-Signature")
	return hmac.Equal([]byte(want), []byte(signature))
}

func readLimited(resp *http.Response, n int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(resp.Body, n))
}
