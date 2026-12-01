package server

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

// Readiness differs from liveness (/api/health): it reports whether PostgreSQL
// is reachable *now*. A failed check answers 503 so an orchestrator restarts or
// stops routing to the instance, while /api/health keeps showing the process is
// up. The response never carries a version or the database error.
const (
	readyCacheTTL    = time.Second
	readyPingTimeout = time.Second
)

var errNoPostgres = errors.New("PostgreSQL is not configured")

// readyCache memoizes the last ping for readyCacheTTL and collapses concurrent
// callers onto one in-flight ping, so a burst of probes (or a hung database)
// cannot open a connection per request. A caller that gives up waiting does not
// cancel the shared ping.
type readyCache struct {
	mu      sync.Mutex
	checked time.Time
	ready   bool
	pending chan struct{}
}

func (c *readyCache) check(ctx context.Context, ping func(context.Context) error) bool {
	if ctx.Err() != nil {
		return false
	}

	c.mu.Lock()
	if !c.checked.IsZero() && time.Since(c.checked) < readyCacheTTL {
		ready := c.ready
		c.mu.Unlock()
		return ready
	}
	if done := c.pending; done != nil {
		c.mu.Unlock()
		select {
		case <-done:
			c.mu.Lock()
			ready := c.ready
			c.mu.Unlock()
			return ready
		case <-ctx.Done():
			return false
		}
	}
	done := make(chan struct{})
	c.pending = done
	c.mu.Unlock()

	pingCtx, cancel := context.WithTimeout(context.Background(), readyPingTimeout)
	err := ping(pingCtx)
	cancel()

	c.mu.Lock()
	c.ready = err == nil
	c.checked = time.Now()
	c.pending = nil
	close(done)
	ready := c.ready
	c.mu.Unlock()
	return ready
}

// ready answers GET /api/ready without a token (requireAuth exempts it). Its
// ping is bounded to one second and runs no application work.
func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	ready := s.readyPG.check(r.Context(), func(ctx context.Context) error {
		if s.m == nil || s.m.pg == nil {
			return errNoPostgres
		}
		return s.m.pg.PingContext(ctx)
	})
	status := http.StatusServiceUnavailable
	if ready {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]bool{"ready": ready})
}
