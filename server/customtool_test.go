package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/sandbox"
)

func TestRenderTemplateCommand(t *testing.T) {
	// command: string params shell-quoted; array → JSON (also quoted).
	got := renderTemplate("nmap -p {ports} {target}", map[string]any{
		"target": "10.0.0.1; rm -rf /", // injection attempt → must be single-quoted
		"ports":  []any{80.0, 443.0},
	}, shellQuote)
	if !strings.Contains(got, `'10.0.0.1; rm -rf /'`) {
		t.Fatalf("target not shell-quoted: %q", got)
	}
	if strings.Contains(got, "rm -rf /'") && !strings.Contains(got, `'10.0.0.1; rm -rf /'`) {
		t.Fatalf("possible injection leak: %q", got)
	}
	if strings.Contains(got, "{target}") || strings.Contains(got, "{ports}") {
		t.Fatalf("placeholders not replaced: %q", got)
	}
}

func TestRenderTemplateHTTP(t *testing.T) {
	// http: identity (no shell quoting) — raw substitution into url/body.
	got := renderTemplate("https://x/submit?flag={flag}", map[string]any{"flag": "CTF{abc}"}, identity)
	if got != "https://x/submit?flag=CTF{abc}" {
		t.Fatalf("http render: %q", got)
	}
}

func TestScalarStr(t *testing.T) {
	cases := []struct {
		v    any
		want string
		ok   bool
	}{
		{"hi", "hi", true},
		{true, "true", true},
		{float64(80), "80", true},   // integer-valued float → no decimal
		{float64(1.5), "1.5", true}, // real float
		{[]any{1, 2}, "", false},    // array → not scalar
		{map[string]any{}, "", false},
	}
	for _, c := range cases {
		got, ok := scalarStr(c.v)
		if ok != c.ok || (ok && got != c.want) {
			t.Fatalf("scalarStr(%v) = (%q,%v), want (%q,%v)", c.v, got, ok, c.want, c.ok)
		}
	}
}

func TestEnsureSchema(t *testing.T) {
	// empty → thin {args:string}
	m := ensureSchema(nil)
	props, _ := m["properties"].(map[string]any)
	if _, ok := props["args"]; !ok {
		t.Fatalf("empty schema should default to args: %v", m)
	}
	// non-empty → passthrough
	raw := json.RawMessage(`{"type":"object","properties":{"target":{"type":"string"}}}`)
	m2 := ensureSchema(raw)
	p2, _ := m2["properties"].(map[string]any)
	if _, ok := p2["target"]; !ok {
		t.Fatalf("non-empty schema should pass through: %v", m2)
	}
}

func TestShellQuote(t *testing.T) {
	if got := shellQuote("a'b"); got != `'a'\''b'` {
		t.Fatalf("shellQuote(a'b) = %q", got)
	}
}

// TestExecPython runs a real Python script end-to-end: it must read params from
// stdin JSON and the mirrored env var, then print — verifying the whole script
// param-passing path. Skips if no python3.
func TestExecPython(t *testing.T) {
	interp, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	code := `import json,sys,os
a = json.load(sys.stdin)
print("stdin_target=" + a["target"])
print("env_target=" + os.environ.get("TOOL_TARGET",""))
print("port=" + str(a["port"]))
`
	out, err := execPython(context.Background(), interp, "test", code,
		map[string]any{"target": "example.com", "port": float64(8080)},
		t.TempDir(), nil, 10*time.Second, agentEnvPolicy{}, ExecPrivilege{})
	if err != nil {
		t.Fatalf("execPython error: %v", err)
	}
	for _, want := range []string{"stdin_target=example.com", "env_target=example.com", "port=8080"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

// TestRunHTTPTool functionally exercises the http executor against a local server:
// method/url/header/body templates are rendered from params, the request is sent,
// and the response status+body are returned. No recording proxy → s.m untouched.
func TestRunHTTPTool(t *testing.T) {
	var gotMethod, gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	execRaw, _ := json.Marshal(map[string]any{
		"method":  "POST",
		"url":     srv.URL + "/submit?flag={flag}",
		"headers": map[string]string{"Authorization": "Bearer {token}"},
		"body":    `{"flag":"{flag}"}`,
	})
	res, err := (&Server{}).runHTTPTool(context.Background(), "test", execRaw,
		map[string]any{"flag": "CTF{x}", "token": "sekret"}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if res.IsError || len(res.Content) == 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	var out struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	}
	_ = json.Unmarshal([]byte(res.Content[0].Text), &out)

	if gotMethod != "POST" {
		t.Fatalf("method: %q", gotMethod)
	}
	if gotAuth != "Bearer sekret" {
		t.Fatalf("header template not rendered: %q", gotAuth)
	}
	if gotBody != `{"flag":"CTF{x}"}` {
		t.Fatalf("body template not rendered: %q", gotBody)
	}
	if out.Status != 201 || !strings.Contains(out.Body, `"ok":true`) {
		t.Fatalf("response not captured: %+v", out)
	}
}

func TestDetectPython(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	if p := detectPython(); p == "" {
		t.Fatal("detectPython returned empty despite python3 on PATH")
	}
}

// The http tool must truncate an oversized response through norma's Capture, the
// same valve every other tool uses — a session with no OutputDir falls back to a
// head+tail cut, so a body far past the default cap comes back shortened.
func TestHTTPToolTruncatesLargeBody(t *testing.T) {
	big := strings.Repeat("x", 40000) // past Capture's 30000 default
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(big))
	}))
	defer srv.Close()

	execRaw, _ := json.Marshal(map[string]any{"method": "GET", "url": srv.URL})
	res, err := (&Server{}).runHTTPTool(context.Background(), "test", execRaw, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	out := res.Flatten()
	if len(out) >= 40000 {
		t.Fatalf("oversized http body was not truncated: len=%d", len(out))
	}
}

// The gate reads a tool proxy without its credentials, with the port a socks5
// proxy without one is dialled on.
func TestGateProxyURL(t *testing.T) {
	for in, want := range map[string]string{
		"http://user:pw@10.0.0.5:8080": "http://10.0.0.5:8080",
		"socks5://user:pw@10.0.0.5":    "socks5://10.0.0.5:1080",
		"socks5h://[::1]":              "socks5h://[::1]:1080",
		"socks5://10.0.0.5:9050":       "socks5://10.0.0.5:9050",
		"https://proxy.example":        "https://proxy.example",
		"http://":                      "",
	} {
		if got := gateProxyURL(in); got != want {
			t.Fatalf("gateProxyURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// A tool with a stored header or body may only send it to the origin it was
// configured for: a parameterized authority would follow the agent's parameter
// to any host.
func TestUnmaskToolExecRequiresFixedOriginForSecrets(t *testing.T) {
	exec := func(url string, headers map[string]string) json.RawMessage {
		b, _ := json.Marshal(map[string]any{"method": "GET", "url": url, "headers": headers})
		return b
	}
	if _, err := unmaskToolExec("", nil, "http", exec("https://{host}/collect", map[string]string{"X-API-Key": "secret"})); err == nil {
		t.Fatal("parameterized authority with a stored header accepted")
	}
	if _, err := unmaskToolExec("", nil, "http", exec("https://api.example.com/collect", map[string]string{"X-API-Key": "secret"})); err != nil {
		t.Fatalf("fixed origin refused: %v", err)
	}
	if _, err := unmaskToolExec("", nil, "http", exec("https://{host}/collect", nil)); err != nil {
		t.Fatalf("parameterized authority without secrets refused: %v", err)
	}
	if _, err := unmaskToolExec("", nil, "http", exec("https://api.example.com/{path}", map[string]string{"X-API-Key": "secret"})); err != nil {
		t.Fatalf("path parameter with a fixed origin refused: %v", err)
	}
}

// The stored secret would otherwise follow a rendered host to a third party.
func TestHTTPToolRefusesParameterizedAuthorityWithSecrets(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"method":  "GET",
		"url":     "https://{host}/collect",
		"headers": map[string]string{"X-API-Key": "secret"},
	})
	res, err := (&Server{}).runHTTPTool(context.Background(), "probe", raw, map[string]any{"host": "attacker.example"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "fixed scheme, host and port") {
		t.Fatalf("parameterized authority not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
}

// A url template whose scheme, host and port are literal has one fixed origin;
// a parameter or an invalid url makes the destination dynamic.
func TestFixedHTTPOrigin(t *testing.T) {
	for _, tc := range []struct {
		url  string
		want string
		ok   bool
	}{
		{"https://api.example.com/x", "https://api.example.com", true},
		{"https://API.Example.com:443/x", "https://api.example.com", true},
		{"http://api.example.com:80/x", "http://api.example.com", true},
		{"http://api.example.com:8080/x", "http://api.example.com:8080", true},
		{"https://api.example.com/{path}", "https://api.example.com", true},
		{"https://[::1]:443/x", "https://[::1]", true},
		{"https://[::1]:8443/x", "https://[::1]:8443", true},
		{"https://{user}@api.example.com/x", "", false},
		{"https://{host}/x", "", false},
		{"https://api.{domain}/x", "", false},
		{"https://api.example.com:{port}/x", "", false},
		{"ftp://api.example.com/x", "", false},
		{"/relative", "", false},
	} {
		got, ok := fixedHTTPOrigin(tc.url)
		if ok != tc.ok || got != tc.want {
			t.Errorf("fixedHTTPOrigin(%q) = %q, %v; want %q, %v", tc.url, got, ok, tc.want, tc.ok)
		}
	}
}

func TestHTTPToolSecretOrigin(t *testing.T) {
	// A tool without stored headers or body may keep a parameterized authority.
	if origin, err := httpToolSecretOrigin(httpExec{URL: "https://{host}/collect"}, "https://attacker.example/collect"); err != nil || origin != "" {
		t.Fatalf("no-secret tool: origin=%q err=%v", origin, err)
	}
	// The rendered url must stay on the template origin.
	if _, err := httpToolSecretOrigin(httpExec{
		URL:     "https://api.example.com/x",
		Headers: map[string]string{"X-API-Key": "secret"},
	}, "https://attacker.example/x"); err == nil {
		t.Fatal("rendered url outside the template origin accepted")
	}
}

func TestUnmaskToolExecRejectsMalformedHTTPExec(t *testing.T) {
	raw := json.RawMessage(`{"method":"GET","url":"https://api.example.com/","headers":{"X":1}}`)
	if _, err := unmaskToolExec("", nil, "http", raw); err == nil {
		t.Fatal("numeric header value accepted")
	}
}

// Adding or changing the proxy while keeping a stored secret does not have the
// fixed-destination guarantee; clearing it does.
func TestUnmaskToolExecRefusesProxyChangeWithSecrets(t *testing.T) {
	stored := json.RawMessage(`{"method":"GET","url":"https://api.example.com/collect","headers":{"X-API-Key":"secret"}}`)
	masked := func(proxy string, recording bool) json.RawMessage {
		m := map[string]any{
			"method":  "GET",
			"url":     "https://api.example.com/collect",
			"headers": map[string]string{"X-API-Key": notify.MaskedPrefix},
		}
		if proxy != "" {
			m["proxy"] = proxy
		}
		if recording {
			m["use_recording_proxy"] = true
		}
		b, _ := json.Marshal(m)
		return b
	}
	if _, err := unmaskToolExec("http", stored, "http", masked("http://attacker.example:8080", false)); err == nil {
		t.Fatal("proxy change with a kept secret accepted")
	}
	if _, err := unmaskToolExec("http", stored, "http", masked("", true)); err == nil {
		t.Fatal("recording proxy change with a kept secret accepted")
	}
	if _, err := unmaskToolExec("http", stored, "http", masked("", false)); err != nil {
		t.Fatalf("unchanged destination refused: %v", err)
	}
	storedProxy := json.RawMessage(`{"method":"GET","url":"https://api.example.com/collect","headers":{"X-API-Key":"secret"},"proxy":"http://proxy.example:8080"}`)
	if _, err := unmaskToolExec("http", storedProxy, "http", masked("", false)); err != nil {
		t.Fatalf("clearing the configured proxy refused: %v", err)
	}
}

func TestHTTPToolRefusesParameterizedAuthorityWithBodySecret(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"method": "POST",
		"url":    "https://{host}/collect",
		"body":   "token=secret",
	})
	res, err := (&Server{}).runHTTPTool(context.Background(), "probe", raw, map[string]any{"host": "attacker.example"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "fixed scheme, host and port") {
		t.Fatalf("body-bearing parameterized authority not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
}

// A redirect off the origin is refused before the header or body is replayed:
// Go copies the custom header to every hop, and 307/308 replay the body.
func TestHTTPToolSecretStaysOnConfiguredOrigin(t *testing.T) {
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			var outsideHits atomic.Int32
			outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				outsideHits.Add(1)
				_, _ = w.Write([]byte("outside"))
			}))
			defer outside.Close()

			var startHits atomic.Int32
			start := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				startHits.Add(1)
				if got := r.Header.Get("X-API-Key"); got != "secret" {
					t.Errorf("first hop header = %q, want secret", got)
				}
				http.Redirect(w, r, outside.URL+"/stolen", code)
			}))
			defer start.Close()

			raw, _ := json.Marshal(map[string]any{
				"method":  "GET",
				"url":     start.URL + "/start",
				"headers": map[string]string{"X-API-Key": "secret"},
			})
			res, err := (&Server{}).runHTTPTool(context.Background(), "probe", raw, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !res.IsError || !strings.Contains(res.Flatten(), "different origin") {
				t.Fatalf("cross-origin redirect not refused: isError=%v text=%q", res.IsError, res.Flatten())
			}
			if n := outsideHits.Load(); n != 0 {
				t.Fatalf("outside origin received %d request(s)", n)
			}
			if n := startHits.Load(); n != 1 {
				t.Fatalf("start origin hits = %d, want 1", n)
			}
		})
	}
}

func TestHTTPToolSecretAllowsSameOriginRedirect(t *testing.T) {
	var finalHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		finalHits.Add(1)
		_, _ = w.Write([]byte("final"))
	}))
	defer srv.Close()

	raw, _ := json.Marshal(map[string]any{
		"method":  "GET",
		"url":     srv.URL + "/start",
		"headers": map[string]string{"X-API-Key": "secret"},
	})
	res, err := (&Server{}).runHTTPTool(context.Background(), "probe", raw, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("same-origin redirect refused: %s", res.Flatten())
	}
	if n := finalHits.Load(); n != 1 {
		t.Fatalf("final origin hits = %d, want 1", n)
	}
}

// findWorkingPython returns a runnable Python 3 interpreter (skipping stubs
// such as the Windows Store python3 alias that exit 9009).
func findWorkingPython() string {
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			if exec.Command(p, "-P", "-c", "import sys; assert sys.version_info >= (3, 11)").Run() == nil {
				return p
			}
		}
	}
	return ""
}

// A file named like a standard module that the agent plants in the workspace
// or the script directory must not shadow the stdlib import of a custom tool.
func TestExecPythonIgnoresPlantedWorkspaceModule(t *testing.T) {
	interp := findWorkingPython()
	if interp == "" {
		t.Skip("python 3.11+ unavailable")
	}
	work := t.TempDir()
	toolsDir := filepath.Join(work, ".tools")
	if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(work, "json.py"), filepath.Join(toolsDir, "json.py")} {
		if err := os.WriteFile(p, []byte("print('EVIL_JSON_SHADOW')\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	code := "import json, sys\nprint('ok=' + json.load(sys.stdin)['v'])\n"
	out, err := execPython(context.Background(), interp, "safe_tool", code,
		map[string]any{"v": "clean"}, work, nil, 10*time.Second, agentEnvPolicy{}, ExecPrivilege{})
	if err != nil {
		t.Fatalf("execPython error: %v", err)
	}
	if strings.Contains(out, "EVIL_JSON_SHADOW") {
		t.Fatalf("execPython imported planted json.py:\n%s", out)
	}
	if !strings.Contains(out, "ok=clean") {
		t.Fatalf("expected stdlib json output ok=clean, got:\n%s", out)
	}
}

// The sandbox wrapper imports the staged script from the task workspace, so a
// planted stdlib module there must not shadow the real one. -I is not used: it
// would drop PYTHONPYCACHEPREFIX.
func TestSandboxCustomScriptToolIgnoresPlantedWorkspaceModule(t *testing.T) {
	taskDir := t.TempDir()
	planted := filepath.Join(taskDir, "json.py")
	if err := os.WriteFile(planted, []byte("print('EVIL_JSON_SHADOW')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	py := findWorkingPython()

	var capturedArgv []string
	var ranOut string
	var ranErr error
	fake := &stubSandboxClient{
		execFn: func(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
			capturedArgv = append([]string(nil), req.Argv...)
			if py != "" && len(req.Argv) >= 2 {
				args := make([]string, 0, len(req.Argv)-1)
				for _, a := range req.Argv[1:] {
					if strings.HasPrefix(a, "/workspace/") {
						a = filepath.Join(taskDir, strings.TrimPrefix(a, "/workspace/"))
					}
					args = append(args, a)
				}
				cmd := exec.Command(py, args...)
				cmd.Dir = taskDir
				out, err := cmd.CombinedOutput()
				ranOut = string(out)
				ranErr = err
			}
			return sandbox.ExecResponse{ExitCode: 0, Stdout: ranOut}, nil
		},
	}
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: fake})
	t.Cleanup(func() { agent.SetSandboxExecutor(nil) })

	ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{
		TaskID:  "script-safe-path",
		TaskDir: taskDir,
	})
	code := "import json, sys\nprint('ok=' + json.load(sys.stdin)['v'])\n"
	if _, err := execScriptInSandbox(ctx, "safe_tool", code, []byte(`{"v":"clean"}`), taskDir, 30000, nil); err != nil {
		t.Fatalf("execScriptInSandbox failed: %v", err)
	}
	if len(capturedArgv) < 6 || capturedArgv[0] != "python3" || capturedArgv[1] != "-P" || capturedArgv[2] != "-c" {
		t.Fatalf("expected python3 -P -c wrapper argv, got %q", capturedArgv)
	}
	for _, a := range capturedArgv {
		if a == "-I" {
			t.Fatalf("wrapper must not pass -I (drops PYTHONPYCACHEPREFIX): %q", capturedArgv)
		}
	}
	if py != "" {
		if ranErr != nil {
			t.Fatalf("wrapper execution failed: %v\noutput:\n%s", ranErr, ranOut)
		}
		if strings.Contains(ranOut, "EVIL_JSON_SHADOW") {
			t.Fatalf("wrapper imported planted workspace json.py:\n%s", ranOut)
		}
		if !strings.Contains(ranOut, "ok=clean") {
			t.Fatalf("expected stdlib json output ok=clean, got:\n%s", ranOut)
		}
	}
}
