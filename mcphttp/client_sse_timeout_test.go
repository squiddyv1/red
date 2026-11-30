package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// legacySSEHangingMessageServer is a legacy SSE MCP server whose /message
// handler never answers tools/call until the test releases it or the client
// abandons the request. initialize and tools/list answer normally.
func legacySSEHangingMessageServer(t *testing.T, release <-chan struct{}) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var flusher http.Flusher
	messages := make(chan []byte, 8)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			mu.Lock()
			flusher = w.(http.Flusher)
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: endpoint\ndata: %s/message?sessionId=test\n\n", "http://"+r.Host)
			flusher.Flush()
			for {
				select {
				case payload := <-messages:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
					flusher.Flush()
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if req.Method == "tools/call" {
				// Hang: the JSON-RPC response never arrives and the POST ack is
				// withheld, so only the client's own timeout can end the call.
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if req.ID == 0 {
				return
			}
			var result any
			switch req.Method {
			case "initialize":
				result = map[string]any{"protocolVersion": legacySSEProtocolVersion}
			case "tools/list":
				result = map[string]any{"tools": []any{map[string]any{"name": "echo", "inputSchema": map[string]any{"type": "object"}}}}
			default:
				result = map[string]any{}
			}
			resultJSON, _ := json.Marshal(result)
			payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(resultJSON)})
			messages <- payload
		default:
			http.NotFound(w, r)
		}
	}))
	return srv
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var to interface{ Timeout() bool }
	return errors.As(err, &to) && to.Timeout()
}

// A JSON-RPC POST to the legacy /message endpoint must honour the configured
// per-request timeout, while the long-lived GET /sse stream stays unbounded.
func TestLegacySSEPostTimeoutDoesNotCutStream(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	srv := legacySSEHangingMessageServer(t, release)
	defer srv.Close()

	c, err := NewSSE(context.Background(), "test", srv.URL+"/sse", nil, false, 1)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()

	start := time.Now()
	_, err = c.Call(context.Background(), "hang", nil)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Call to a hanging /message returned no error")
	}
	if !isTimeoutError(err) {
		t.Fatalf("Call err = %v, want a timeout", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("Call was not bounded by the 1s timeout: %v", elapsed)
	}

	// The POST timeout must not touch the SSE stream: after more than the
	// timeout has elapsed, a later request still flows over the same stream.
	time.Sleep(1200 * time.Millisecond)
	tools, err := c.Tools(context.Background())
	if err != nil || len(tools) != 1 {
		t.Fatalf("stream was cut by the POST timeout: Tools() = %d tools, %v", len(tools), err)
	}
}
