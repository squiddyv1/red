package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// The SSE frame grammar parseSSE implements: comments and event fields are
// ignored, consecutive data: lines belong to one frame and are concatenated,
// frames are separated by blank lines, and only the response carrying wantID is
// returned.
func TestParseSSEFrames(t *testing.T) {
	const response = `{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`
	const other = `{"jsonrpc":"2.0","id":9,"result":{"ok":false}}`
	cases := []struct {
		name string
		body string
	}{
		{"plain data", "data: " + response + "\n\n"},
		{"comment and event ignored", ": keep-alive\nevent: message\ndata: " + response + "\n\n"},
		{"multi-line data", "data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":7,\ndata: \"result\":{\"ok\":true}}\n\n"},
		{"skips other ids", "data: " + other + "\n\ndata: " + response + "\n\n"},
		{"no trailing blank line", "data: " + response + "\n"},
		{"crlf", "data: " + response + "\r\n\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := parseSSE(strings.NewReader(tc.body), 7)
			if err != nil {
				t.Fatalf("parseSSE: %v", err)
			}
			if got := string(resp.Result); got != `{"ok":true}` {
				t.Fatalf("result = %s, want the id-7 frame", got)
			}
		})
	}
}

// No matching frame (comments only, invalid JSON, or only other IDs) is an
// error, not an empty success.
func TestParseSSENoMatchingResponse(t *testing.T) {
	for _, body := range []string{
		": ping\n\n",
		"data: not json\n\n",
		"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n",
	} {
		_, err := parseSSE(strings.NewReader(body), 7)
		if err == nil || !strings.Contains(err.Error(), "no matching response in event stream") {
			t.Fatalf("parseSSE(%q) err = %v, want the no-matching-response error", body, err)
		}
	}
}

// readSSEEndpoint skips everything that is not a non-empty data field and
// resolves a relative endpoint against the stream URL.
func TestReadSSEEndpoint(t *testing.T) {
	body := ": comment\nevent: endpoint\ndata:\ndata: /message?sessionId=x\n\n"
	got, err := readSSEEndpoint(bufio.NewReader(strings.NewReader(body)), "https://example.com/sse?y=1")
	if err != nil {
		t.Fatalf("readSSEEndpoint: %v", err)
	}
	if got != "https://example.com/message?sessionId=x" {
		t.Fatalf("endpoint = %q", got)
	}
}

func TestReadSSEEndpointAbsolute(t *testing.T) {
	got, err := readSSEEndpoint(bufio.NewReader(strings.NewReader("data: https://other.example/m\n")), "https://example.com/sse")
	if err != nil {
		t.Fatalf("readSSEEndpoint: %v", err)
	}
	if got != "https://other.example/m" {
		t.Fatalf("endpoint = %q", got)
	}
}

func TestReadSSEEndpointEOF(t *testing.T) {
	_, err := readSSEEndpoint(bufio.NewReader(strings.NewReader(": nothing\n")), "https://example.com/sse")
	if err == nil || !strings.Contains(err.Error(), "mcp sse endpoint") {
		t.Fatalf("err = %v, want the endpoint error on EOF", err)
	}
}

// The legacy reader decodes one single-line data frame per event and skips
// comments and event fields. A frame split across several data lines is not
// valid single-line JSON and must be ignored, exactly as before.
func TestReadLegacySSE(t *testing.T) {
	newClient := func(id int) (*Client, chan *rpcResponse) {
		ch := make(chan *rpcResponse, 1)
		return &Client{
			pending:    map[int]chan *rpcResponse{id: ch},
			streamDone: make(chan struct{}),
			streamErr:  make(chan error, 1),
		}, ch
	}

	t.Run("single line decoded", func(t *testing.T) {
		c, ch := newClient(7)
		body := ": comment\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true}}\n\n"
		go c.readLegacySSE(bufio.NewReader(strings.NewReader(body)))
		select {
		case resp := <-ch:
			if string(resp.Result) != `{"ok":true}` {
				t.Fatalf("result = %s", resp.Result)
			}
		case <-time.After(time.Second):
			t.Fatal("single-line frame was not delivered")
		}
	})

	t.Run("multi-line ignored", func(t *testing.T) {
		c, ch := newClient(7)
		body := "data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":7,\"result\":{}}\n\n"
		done := make(chan struct{})
		go func() {
			c.readLegacySSE(bufio.NewReader(strings.NewReader(body)))
			close(done)
		}()
		select {
		case <-ch:
			t.Fatal("multi-line data frame decoded; the legacy reader only reads single-line frames")
		case <-done:
		}
	})
}

// A non-2xx reply from the Streamable HTTP transport keeps its exact error text.
func TestStreamableClientHTTPStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := New(context.Background(), "t", srv.URL, nil, false, 0)
	if err == nil || !strings.Contains(err.Error(), "mcp http 500: boom") {
		t.Fatalf("New err = %v, want `mcp http 500: boom`", err)
	}
}

// A non-2xx tools/call reply maps to the same transport error after initialize.
func TestStreamableClientCallHTTPStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18"}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/call":
			http.Error(w, "nope", http.StatusServiceUnavailable)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := New(context.Background(), "t", srv.URL, nil, false, 0)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	_, err = c.Call(context.Background(), "x", nil)
	if err == nil || !strings.Contains(err.Error(), "mcp http 503: nope") {
		t.Fatalf("Call err = %v, want `mcp http 503: nope`", err)
	}
}

// A 2xx JSON reply that is not a JSON-RPC response is a decode error.
func TestStreamableClientBadJSONResponse(t *testing.T) {
	srv := resultToolServer(t, func(int) string { return `not a result` })
	defer srv.Close()
	c, err := New(context.Background(), "t", srv.URL, nil, false, 0)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	_, err = c.Call(context.Background(), "echo", nil)
	if err == nil || !strings.Contains(err.Error(), "mcp: decode json response") {
		t.Fatalf("Call err = %v, want the decode-json error", err)
	}
}

// resultToolServer serves one Streamable HTTP MCP endpoint whose tools/call
// result body is supplied by result. result is the raw JSON value of "result".
func resultToolServer(t *testing.T, result func(id int) string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18"}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"echo","description":"e","inputSchema":{"type":"object"}}]}}`, req.ID)
		case "tools/call":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, result(req.ID))
		default:
			http.NotFound(w, r)
		}
	}))
}

const twoTextBlocks = `{"content":[{"type":"text","text":"a"},{"type":"text","text":"b"}]}`

// Both Call and the CoreTool wrapper concatenate every content block's text.
func TestToolCallResultConcatenatesText(t *testing.T) {
	srv := resultToolServer(t, func(int) string { return twoTextBlocks })
	defer srv.Close()
	ctx := context.Background()
	c, err := New(ctx, "t", srv.URL, nil, false, 0)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()

	if got, err := c.Call(ctx, "echo", nil); err != nil || got != "ab" {
		t.Fatalf("Call() = %q, %v, want ab", got, err)
	}

	tools, err := c.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("Tools() = %v, %v", tools, err)
	}
	res, err := tools[0].Call(ctx, json.RawMessage(`{}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	if res.IsError || res.Flatten() != "ab" {
		t.Fatalf("result = %+v, want text ab and no error", res)
	}
}

// Call turns isError:true into an error carrying the text; the wrapper preserves
// it as a tool error result.
func TestToolCallResultIsError(t *testing.T) {
	srv := resultToolServer(t, func(int) string {
		return `{"content":[{"type":"text","text":"bad"}],"isError":true}`
	})
	defer srv.Close()
	ctx := context.Background()
	c, err := New(ctx, "t", srv.URL, nil, false, 0)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()

	text, err := c.Call(ctx, "echo", nil)
	if text != "bad" || err == nil || !strings.Contains(err.Error(), `mcp tool "echo" error: bad`) {
		t.Fatalf("Call() = %q, %v, want bad / the tool error", text, err)
	}

	tools, err := c.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("Tools() = %v, %v", tools, err)
	}
	res, err := tools[0].Call(ctx, json.RawMessage(`{}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "bad") {
		t.Fatalf("result = %+v, want an error result carrying bad", res)
	}
}

// A tools/call result that is not the expected envelope is a bad response; the
// two entry points prefix it differently.
func TestToolCallResultBadEnvelope(t *testing.T) {
	srv := resultToolServer(t, func(int) string { return `123` })
	defer srv.Close()
	ctx := context.Background()
	c, err := New(ctx, "t", srv.URL, nil, false, 0)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()

	if _, err := c.Call(ctx, "echo", nil); err == nil || !strings.Contains(err.Error(), "bad MCP response") {
		t.Fatalf("Call err = %v, want the bad-response error", err)
	}

	tools, err := c.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("Tools() = %v, %v", tools, err)
	}
	res, err := tools[0].Call(ctx, json.RawMessage(`{}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "Error: bad MCP response") {
		t.Fatalf("result = %+v, want the wrapper's bad-response error", res)
	}
}

// A server that answers tools/call with text/event-stream: the client parses the
// frame from the stream instead of a JSON body.
func TestStreamableClientSSEResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18"}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/call":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, ": keep-alive\nevent: message\n")
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"hi\"}]}}\n\n", req.ID)
			w.(http.Flusher).Flush()
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	c, err := New(ctx, "t", srv.URL, nil, false, 0)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	if got, err := c.Call(ctx, "echo", nil); err != nil || got != "hi" {
		t.Fatalf("Call() = %q, %v, want hi", got, err)
	}
}

// NewSSE reports a non-2xx stream GET with the legacy transport's error text.
func TestLegacySSEStreamStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "missing", http.StatusNotFound)
	}))
	defer srv.Close()
	_, err := NewSSE(context.Background(), "t", srv.URL+"/sse", nil, false, 0)
	if err == nil || !strings.Contains(err.Error(), "mcp sse http 404: missing") {
		t.Fatalf("NewSSE err = %v, want `mcp sse http 404: missing`", err)
	}
}

// NewSSE reports a non-2xx POST /message with the same prefix.
func TestLegacySSEPostStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: endpoint\ndata: http://%s/message\n\n", r.Host)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/message":
			http.Error(w, "denied", http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	_, err := NewSSE(context.Background(), "t", srv.URL+"/sse", nil, false, 0)
	if err == nil || !strings.Contains(err.Error(), "mcp sse http 403: denied") {
		t.Fatalf("NewSSE err = %v, want `mcp sse http 403: denied`", err)
	}
}
