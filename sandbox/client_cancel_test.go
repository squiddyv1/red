package sandbox

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A run deadline or cancellation is not a runner outage: it must not be
// reported as ErrRunnerUnavailable, or the panel pauses a healthy task.
func TestClientCancellationIsNotRunnerUnavailable(t *testing.T) {
	for _, stage := range []string{"headers", "body"} {
		for _, reason := range []string{"cancel", "deadline"} {
			t.Run(stage+"/"+reason, func(t *testing.T) {
				entered := make(chan struct{})
				release := make(chan struct{})
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					if stage == "body" {
						w.WriteHeader(http.StatusOK)
						w.(http.Flusher).Flush()
					}
					close(entered)
					<-release
				}))
				defer srv.Close()
				defer close(release)
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				defer cancel()
				want := context.DeadlineExceeded
				if reason == "cancel" {
					want = context.Canceled
					go func() {
						select {
						case <-entered:
							cancel()
						case <-ctx.Done():
						}
					}()
				}
				_, err := NewClient(srv.URL, "").Exec(ctx, "1", ExecRequest{Argv: []string{"true"}})
				if !errors.Is(err, want) || IsUnavailable(err) {
					t.Fatalf("Exec error = %v, want %v without unavailability", err, want)
				}
			})
		}
	}
}
