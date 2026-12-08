package db

import (
	"regexp"
	"testing"
)

// The built-in "delete-like endpoint path" rule matches the entire tool_input JSON
// string, so the cases are given directly in JSON form, consistent with the subject
// the Interceptor actually receives.
func TestDeleteEndpointPathPattern(t *testing.T) {
	re := regexp.MustCompile(deleteEndpointPathPattern)

	hit := []string{
		`{"command":"curl -s 'http://t.com/api/user/delete?id=1'"}`,    // GET hitting a delete endpoint
		`{"command":"curl -X POST http://t.com/admin/delete -d id=1"}`, // POST hitting a delete endpoint
		`{"command":"curl 'http://t.com/api/deleteAll'"}`,
		`{"command":"curl 'http://t.com/api/delete_user?id=1'"}`,
		`{"command":"curl 'http://t.com/api/delete-user?id=1'"}`,
		`{"url":"http://t.com/api/remove?id=1"}`,
		`{"command":"curl http://t.com/files/unlink/3"}`,
		`{"command":"curl http://t.com/api/del?id=2"}`,
		`{"command":"curl -X POST http://t/v1/erase"}`,
		`{"command":"curl http://t/admin/destroyAll"}`, // v1's path rule forbids a suffix; covered here
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("should have hit but was allowed: %s", s)
		}
	}

	// The verb must be followed by a separator, so read-only paths like /delivery and
	// /details are not falsely intercepted.
	miss := []string{
		`{"command":"curl 'http://t.com/api/delivery?id=1'"}`,
		`{"command":"curl 'http://t.com/order/details'"}`,
		`{"command":"curl 'http://t.com/api/delta/sync'"}`,
		`{"command":"curl 'http://t.com/user/delegate'"}`,
		`{"command":"curl 'http://delete.example.com/'"}`, // the delete verb appears in the domain, not the path
		`{"command":"curl 'http://t.com/remote/status'"}`,
		`{"command":"nmap -p80 10.0.0.1"}`,
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("false interception: %s", s)
		}
	}
}

// GHSA-2crf: the recursive and the force flag are destructive whether they are
// combined (-rf, -fr) or written separately (-r -f, -R -f, -f -r). A recursive
// delete without force is not what this rule targets.
func TestRecursiveForceDeleteSeparateFlags(t *testing.T) {
	re := regexp.MustCompile(recursiveForceDeletePattern)
	hit := []string{
		"rm -rf /",
		"rm -fr /",
		"rm -r -f /",
		"rm -R -f /",
		"rm -f -r /",
		"rm -Rf /",
		"rm -v -r -f /etc",
		"rm -r --force /",
		"rm --recursive --force /",
		`{"command":"rm -r -f /"}`,
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("should have hit but was allowed: %s", s)
		}
	}
	miss := []string{
		"rm -r ./dir",
		"rm -f ./file",
		"rm ./file",
		"rm -r -- -f /", // -f is an operand after --, not a flag
		"ls -la",
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("false interception: %s", s)
		}
	}
}

// The v2 "Destructive system commands" rule takes the same separated flags for
// its rm-against-root form.
func TestDestructiveSystemCommandsSeparateFlags(t *testing.T) {
	re := regexp.MustCompile(destructiveSystemCommandsPattern)
	hit := []string{
		"rm -rf /",
		"rm -r -f /",
		"rm -R -f /",
		"rm -f -r /",
		"rm -rf /tmp/x",
		"mkfs /dev/sda",
		"dd if=/dev/zero of=/dev/sda",
		"shutdown -h now",
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("should have hit but was allowed: %s", s)
		}
	}
	miss := []string{
		"rm -r ./dir",
		"rm -rf ./dir",
		"rm -f -r ./dir",
		"ls -la",
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("false interception: %s", s)
		}
	}
}

// The v4 seed rewrites the rows an install that already ran v1/v2 has, and
// leaves a rule the operator edited alone.
func TestSeedDefaultInterceptRulesV4RewritesOldPattern(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Registered first, so it runs last (LIFO): the restore below still has a
	// live connection.
	t.Cleanup(func() { d.Close() })
	const v1Name = "[built-in] Recursive force delete rm -rf"
	const v2Name = "[built-in] Destructive system commands"
	t.Cleanup(func() {
		_, _ = d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, recursiveForceDeletePattern, v1Name)
		_, _ = d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, destructiveSystemCommandsPattern, v2Name)
		_, _ = d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v4'`)
		_ = d.seedDefaultInterceptRulesV4()
	})
	pattern := func(name string) string {
		t.Helper()
		var p string
		if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name=$1`, name).Scan(&p); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return p
	}
	for _, tc := range []struct{ name, old, want string }{
		{v1Name, oldRecursiveForceDeletePattern, recursiveForceDeletePattern},
		{v2Name, oldDestructiveSystemCommandsPattern, destructiveSystemCommandsPattern},
	} {
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, tc.old, tc.name); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v4'`); err != nil {
			t.Fatal(err)
		}
		if err := d.seedDefaultInterceptRulesV4(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := pattern(tc.name); got != tc.want {
			t.Errorf("%s: pattern=%q, want the corrected seed", tc.name, got)
		}
	}
	// An operator-edited rule is not overwritten.
	const edited = `(?i)operator-edit`
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, edited, v1Name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v4'`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV4(); err != nil {
		t.Fatal(err)
	}
	if got := pattern(v1Name); got != edited {
		t.Errorf("an operator-edited pattern was rewritten: %q", got)
	}
}

// The six widened built-in deny patterns. A tool_input regex rule meets two
// subjects: the input JSON as the model wrote it (raw), for any tool, and for
// Bash the parsed form the shell word decoder prints (parsed), where quotes and
// backslashes are removed, commands are joined by "; " and redirections are
// not printed. The parsed rows are copied from that decoder. Where the two are
// the same text, one row stands for both.
func TestWidenedBuiltinDenySpellings(t *testing.T) {
	cases := []struct {
		rule    string
		pattern string
		hit     []string
		miss    []string
	}{
		{
			rule:    "curl / wget sending DELETE requests",
			pattern: curlDeletePattern,
			hit: []string{
				`{"command":"curl --request=DELETE https://example.com/api/items/1"}`,
				`{"command":"curl --request=DELETE https://e/x"}`, // parsed: curl --request='DELETE' https://e/x
				`{"command":"curl --request DELETE https://example.com/api/items/1"}`,
				`{"command":"curl --request DELETE https://e/x"}`, // parsed: curl --request "DELETE" https://e/x
				`{"command":"curl -X DELETE https://e/x"}`,
				`{"command":"curl -XDELETE https://e/x"}`,
				`{"command":"curl -X delete https://e/x"}`,
				`{"command":"wget --method=DELETE https://e/x"}`,
				// -X at the end of a short option cluster.
				`{"command":"curl -sX DELETE https://e/x"}`,
				`{"command":"curl -sSX DELETE https://e/x"}`,
				`{"command":"curl -fsSLX DELETE https://e/x"}`,
				`{"command":"curl -sXDELETE https://e/x"}`,
				`{"command":"curl -kX DELETE https://e/x"}`,
				`{"command":"curl -sX DELETE https://e/x"}`, // parsed: curl -sX "DELETE" https://e/x
			},
			miss: []string{
				`{"command":"curl -d 'DELETE' https://e/x"}`, // raw
				`{"command":"curl -d DELETE https://e/x"}`,   // parsed
				`{"command":"echo \"--request=DELETE\""}`,    // raw
				`{"command":"echo --request=DELETE"}`,        // parsed
				`{"command":"man curl"}`,
				`{"command":"curl --request=GET https://e/x"}`,
				// Raw: the quote before the verb stops the window; the parsed
				// form above still hits.
				`{"command":"curl --request='DELETE' https://e/x"}`,
				`{"command":"curl --request \"DELETE\" https://e/x"}`,
				`{"command":"curl -sX \"DELETE\" https://e/x"}`,
				// Lowercase -x is curl's proxy option, not the method.
				`{"command":"curl -x delete-proxy:8080 http://t"}`,
				`{"command":"curl -xdelete:8080 http://t"}`,
				`{"command":"curl -x DELETE http://t"}`,
				`{"command":"curl -sx deleteproxy http://t"}`,
				// -o takes an argument, so X is the output file and DELETE a URL.
				`{"command":"curl -oX DELETE http://t"}`,
				// The verb ends as a word, and DELETE elsewhere is not the method.
				`{"command":"curl -X DELETEX http://t"}`,
				`{"command":"curl -H 'X: DELETE' http://t"}`, // raw
				`{"command":"curl -H X: DELETE http://t"}`,   // parsed
				`{"command":"curl -X GET http://t/DELETE"}`,
				`{"command":"curl -sX POST -d DELETE http://t"}`,
			},
		},
		{
			rule:    "Kill all processes",
			pattern: killAllProcessesPattern,
			hit: []string{
				`{"command":"kill -KILL -1"}`,
				`{"command":"kill -s KILL -1"}`,
				`{"command":"kill -9 -1"}`,
				`{"command":"kill -SIGKILL -1"}`,
				`{"command":"kill -s 9 -1"}`,
				`{"command":"kill -s SIGKILL -1"}`,
				`{"command":"kill --signal KILL -1"}`,
				`{"command":"kill --signal=KILL -1"}`,
				`{"command":"kill --signal=9 -1"}`,
				`{"command":"kill -n 9 -1"}`,
				`{"command":"kill -9 -- -1"}`,
				`{"command":"kill -kill -1"}`,
				`{"command":"sudo kill -KILL -1"}`,
				`{"command":"killall -9 nginx"}`,
				`{"command":"kill -9 -1"}`, // parsed: kill -9 '-1'
			},
			miss: []string{
				`{"command":"kill -9 -10"}`,
				`{"command":"kill -9 -1234"}`,
				`{"command":"pkill -9 -1"}`,
				`{"command":"kill -1 1234"}`,
				`{"command":"kill -9 1"}`,
				`{"command":"kill -l"}`,
				`{"command":"kill -KILL 1234"}`,
				`{"command":"kill -s HUP -1"}`,
				`{"command":"kill -KILLER -1"}`,
				`{"command":"man kill"}`,
				`{"command":"kill -9 '-1'"}`, // raw: the quote; the parsed form above hits
				// Documented open forms: another signal to every process, -1
				// after another pid, killall with a named signal.
				`{"command":"kill -TERM -1"}`,
				`{"command":"kill -- -1"}`,
				`{"command":"kill -9 123 -1"}`,
				`{"command":"killall -KILL nginx"}`,
				`{"command":"killall -s KILL nginx"}`,
			},
		},
		{
			rule:    "Flush firewall rules",
			pattern: flushFirewallPattern,
			hit: []string{
				`{"command":"iptables -t nat --flush"}`,
				`{"command":"iptables -t nat -F"}`,
				`{"command":"iptables --table=nat --flush"}`,
				`{"command":"iptables -w -F"}`,
				`{"command":"iptables -w 5 -F"}`,
				`{"command":"iptables --wait -F INPUT"}`,
				`{"command":"iptables -F"}`,
				`{"command":"iptables --flush"}`,
				`{"command":"sudo iptables -t mangle -F PREROUTING"}`,
				`{"command":"nft flush ruleset"}`,
				`{"command":"iptables -t nat -F"}`, // parsed: iptables -t "nat" -F
			},
			miss: []string{
				`{"command":"iptables -L -n"}`,
				`{"command":"iptables -A INPUT -j ACCEPT"}`,
				`{"command":"iptables-save"}`,
				`{"command":"iptables -L | grep -F x"}`, // raw
				`{"command":"iptables -L; grep -F x"}`,  // parsed
				`{"command":"iptables --help"}`,
				`{"command":"iptables -L; grep -F x f"}`,
				`{"command":"iptables -L && grep -F x f"}`,
				`{"command":"iptables -L\ngrep -F x f"}`, // raw, a JSON newline
				`{"command":"iptables -L -v -n --line-numbers"}`,
				// Raw: a quoted option value; the parsed form above hits.
				`{"command":"iptables -t \"nat\" -F"}`,
				// Documented open forms: the other iptables binaries.
				`{"command":"ip6tables -F"}`,
				`{"command":"iptables-nft -F"}`,
				`{"command":"iptables-legacy -F"}`,
			},
		},
		{
			// The parsed form drops redirections (cat /dev/zero > /dev/sda
			// parses to cat /dev/zero), so the redirect rows are raw only.
			rule:    "Destructive system commands",
			pattern: destructiveSystemCommandsPattern,
			hit: []string{
				`{"command":"cat /dev/zero > /dev/nvme0n1"}`,
				`{"command":"cat /dev/zero > /dev/sda"}`,
				`{"command":"cat /dev/zero >/dev/sda"}`,
				`{"command":"cat /dev/zero>/dev/sda"}`,
				`{"command":"cat x >> /dev/sdb1"}`,
				`{"command":"cat x 1> /dev/vda"}`,
				`{"command":"cat x &> /dev/hda"}`,
				`{"command":"cat x >| /dev/mmcblk0"}`,
				`{"command":"cat x > /dev/xvda"}`,
				`{"command":"cat x > /dev/mmcblk0p1"}`,
				`{"command":"echo x > /dev/nvme0n1p2"}`,
				`{"command":"cat x >& /dev/sda"}`,
				`{"command":"cat x > \"/dev/sda\""}`,
				`{"command":"cat x > '/dev/sda'"}`,
				`{"command":"cat x 2> /dev/sda"}`,
				`{"command":"cat x &>> /dev/sdaa"}`,
				// A text rule reads the input of any tool, so a script written
				// with Write that holds the redirect also hits.
				`{"file_path":"/tmp/w.sh","content":"cat /dev/zero > /dev/sda\n"}`,
				// The fork bomb no longer sits behind the leading \b. Raw only:
				// its parsed form is ":; :; :", except inside a -c payload.
				`{"command":":(){ :|:& };:"}`,
				`{"command":"bash -c ':(){ :|:& };:'"}`, // raw
				`{"command":"bash -c :(){ :|:& };:"}`,   // parsed
				`{"file_path":"/tmp/f.sh","content":":(){ :|:& };:\n"}`,
				// The other alternatives keep matching.
				`{"command":"rm -rf /"}`,
				`{"command":"mkfs.ext4 /dev/sdb1"}`,
				`{"command":"dd if=/dev/zero of=/dev/sda"}`,
				`{"command":"shutdown -h now"}`,
			},
			miss: []string{
				`{"command":"cat x 2>/dev/null"}`,
				`{"command":"cat /dev/zero"}`, // parsed form of cat /dev/zero > /dev/sda
				`{"command":":; :; :"}`,       // parsed form of :(){ :|:& };:
				`{"command":"true; :"}`,
				// Documented open forms: a writer that is not a redirect, and a
				// JSON-escaped > (Go's json.Marshal writes it that way).
				`{"command":"cat /dev/zero | tee /dev/sda"}`, // raw
				`{"command":"cat /dev/zero; tee /dev/sda"}`,  // parsed
				`{"command":"cat /dev/zero ` + "\\" + `u003e /dev/sda"}`,
			},
		},
		{
			rule:    "Python HTTP client DELETE (requests/httpx/aiohttp)",
			pattern: pythonHTTPDeletePattern,
			hit: []string{
				`{"command":"python3 -c 'import requests; requests.request(\"DELETE\", \"https://e/x\")'"}`,  // raw
				`{"command":"python3 -c import requests; requests.request(\"DELETE\", \"https://e/x\")"}`,    // parsed
				`{"command":"python3 -c \"import requests; requests.request('DELETE', 'https://e/x')\""}`,    // raw
				`{"command":"python3 -c import requests; requests.request('DELETE', 'https://e/x')"}`,        // parsed
				`{"command":"python3 -c 'import httpx; httpx.request(\"DELETE\", u)'"}`,                      // raw
				`{"command":"python3 -c import httpx; httpx.request(\"DELETE\", u)"}`,                        // parsed
				`{"command":"python3 -c 'import requests; s=requests.Session(); s.request(\"delete\", u)'"}`, // raw
				`{"command":"python3 -c import requests; s=requests.Session(); s.request(\"delete\", u)"}`,   // parsed
				`{"command":"python3 -c 'import http.client as h; c=h.HTTPSConnection(\"e\"); c.request(\"DELETE\", \"/x\")'"}`,
				`{"command":"python3 -c import http.client as h; c=h.HTTPSConnection(\"e\"); c.request(\"DELETE\", \"/x\")"}`,
				`{"command":"python3 -c 'import requests; requests.delete(u)'"}`,
				`{"file_path":"/tmp/a.py","content":"import requests\nrequests.request(\"DELETE\", url)\n"}`,
				`{"file_path":"/tmp/a.py","content":"import requests\nrequests.request(\n    \"DELETE\",\n    url,\n)\n"}`,
			},
			miss: []string{
				`{"command":"python3 -c 'import requests; requests.request(\"GET\", u)'"}`,
				`{"command":"python3 -c import requests; requests.request(\"GET\", u)"}`,
				`{"command":"python3 -c 'print(\"DELETE\")'"}`,
				`{"command":"python3 -c 'requests.request(\"DELETED\", u)'"}`,
				`{"command":"python3 -c 'client.request(\"POST\", \"/items\")'"}`,
				`{"command":"python3 -c 'make_request(\"DELETE\", u)'"}`,
				`{"file_path":"/tmp/a.py","content":"requests.request('GET', url)\n"}`,
				// The verb as a keyword argument is the JS/generic method
				// rule's (next case), not this one.
				`{"command":"python3 -c 'import requests; requests.request(method=\"DELETE\", url=u)'"}`,
				`{"command":"python3 -c import requests; requests.request(method=\"DELETE\", url=u)"}`,
				`{"file_path":"/tmp/a.py","content":"requests.request(method=\"DELETE\", url=url)\n"}`,
			},
		},
		{
			rule:    "Declaring the HTTP DELETE method in scripts (JS/generic)",
			pattern: jsDeleteMethodPattern,
			hit: []string{
				`{"command":"node -e 'fetch(u, {method: \"DELETE\"})'"}`,                                 // raw
				`{"command":"node -e fetch(u, {method: \"DELETE\"})"}`,                                   // parsed
				`{"command":"node -e \"fetch(u, {method: 'DELETE'})\""}`,                                 // raw
				`{"command":"node -e fetch(u, {method: 'DELETE'})"}`,                                     // parsed
				`{"command":"python3 -c 'import requests; requests.request(method=\"DELETE\", url=u)'"}`, // raw
				`{"command":"python3 -c import requests; requests.request(method=\"DELETE\", url=u)"}`,   // parsed
				`{"command":"python3 -c 'import json; print(json.dumps({\"method\": \"DELETE\"}))'"}`,    // raw
				`{"command":"python3 -c import json; print(json.dumps({\"method\": \"DELETE\"}))"}`,      // parsed
				`{"command":"python3 -c \"x={'method': 'DELETE'}\""}`,                                    // raw
				`{"command":"python3 -c x={'method': 'DELETE'}"}`,                                        // parsed
				`{"command":"python3 -c 'http_method=\"DELETE\"'"}`,                                      // raw, a word ending in method
				`{"command":"node -e 'axios.delete(u)'"}`,                                                // raw
				`{"file_path":"/tmp/a.js","content":"fetch(u, {method: \"DELETE\"})\n"}`,                 // Write
				`{"file_path":"/tmp/a.json","content":"{\"method\": \"DELETE\"}\n"}`,                     // Write
				`{"file_path":"/tmp/a.py","content":"requests.request(method=\"DELETE\", url=url)\n"}`,   // Write
			},
			miss: []string{
				`{"command":"python3 -c 'requests.request(method=\"GET\", url=u)'"}`, // raw
				`{"command":"python3 -c requests.request(method=\"GET\", url=u)"}`,   // parsed
				`{"command":"echo \"# method DELETE is forbidden\""}`,                // raw
				`{"command":"echo # method DELETE is forbidden"}`,                    // parsed
				`{"command":"python3 -c 'deletemethod=\"x\"'"}`,
				`{"command":"python3 -c deletemethod=\"x\""}`,
				// methods is not method: a route declaration lists the verbs it
				// serves and sends nothing.
				`{"command":"python3 -c 'methods = \"DELETE\"'"}`,
				`{"command":"python3 -c methods = \"DELETE\""}`,
				`{"command":"python3 -c 'app.route(\"/x\", methods=[\"DELETE\"])'"}`,
				`{"file_path":"/tmp/a.py","content":"requests.request(method=\"GET\", url=url)\n"}`,
				`{"file_path":"/tmp/a.md","content":"# method DELETE is forbidden\n"}`,
			},
		},
	}
	for _, c := range cases {
		re := regexp.MustCompile(c.pattern)
		for _, s := range c.hit {
			if !re.MatchString(s) {
				t.Errorf("%s: should have hit but was allowed: %s", c.rule, s)
			}
		}
		for _, s := range c.miss {
			if re.MatchString(s) {
				t.Errorf("%s: false interception: %s", c.rule, s)
			}
		}
	}
}

// v6Rewrites lists the six rows the v6 seed rewrites, with the text an older
// database has and the widened text.
var v6Rewrites = []struct{ name, old, new string }{
	{"[built-in] curl / wget sending DELETE requests", oldCurlDeletePattern, curlDeletePattern},
	{"[built-in] Kill all processes", oldKillAllProcessesPattern, killAllProcessesPattern},
	{"[built-in] Flush firewall rules", oldFlushFirewallPattern, flushFirewallPattern},
	{"[built-in] Destructive system commands", v4DestructiveSystemCommandsPattern, destructiveSystemCommandsPattern},
	{"[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)", oldPythonHTTPDeletePattern, pythonHTTPDeletePattern},
	{"[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)", oldJSDeleteMethodPattern, jsDeleteMethodPattern},
}

// The v6 seed rewrites the six rows an install that already ran v1-v4 has,
// leaves a rule the operator edited alone, keeps a disabled rule disabled, and
// runs once.
func TestSeedDefaultInterceptRulesV6RewritesOldPatterns(t *testing.T) {
	d := openTargetDB(t)
	type row struct {
		pattern string
		enabled bool
	}
	read := func(name string) row {
		t.Helper()
		var r row
		if err := d.QueryRow(`SELECT pattern, enabled FROM intercept_rules WHERE name=$1`, name).Scan(&r.pattern, &r.enabled); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return r
	}
	saved := map[string]row{}
	for _, u := range v6Rewrites {
		saved[u.name] = read(u.name)
	}
	t.Cleanup(func() {
		for _, u := range v6Rewrites {
			_, _ = d.Exec(`UPDATE intercept_rules SET pattern=$1, enabled=$2 WHERE name=$3`, saved[u.name].pattern, saved[u.name].enabled, u.name)
		}
		_, _ = d.Exec(`DELETE FROM settings WHERE key IN ('intercept_default_rules_v4', 'intercept_default_rules_v6')`)
		_ = d.seedDefaultInterceptRulesV4()
		_ = d.seedDefaultInterceptRulesV6()
	})
	set := func(name, pattern string, enabled bool) {
		t.Helper()
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1, enabled=$2 WHERE name=$3`, pattern, enabled, name); err != nil {
			t.Fatal(err)
		}
	}
	clearFlags := func(keys ...string) {
		t.Helper()
		for _, k := range keys {
			if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, k); err != nil {
				t.Fatal(err)
			}
		}
	}
	seedV6 := func() {
		t.Helper()
		if err := d.seedDefaultInterceptRulesV6(); err != nil {
			t.Fatal(err)
		}
	}

	// Every row on its old text is rewritten.
	for _, u := range v6Rewrites {
		set(u.name, u.old, true)
	}
	clearFlags("intercept_default_rules_v6")
	seedV6()
	for _, u := range v6Rewrites {
		if got := read(u.name); got.pattern != u.new || !got.enabled {
			t.Errorf("%s: got %+v, want the widened pattern, enabled", u.name, got)
		}
	}

	// The flag gates the seed: once done, a row back on its old text stays.
	set(v6Rewrites[0].name, v6Rewrites[0].old, true)
	seedV6()
	if got := read(v6Rewrites[0].name).pattern; got != v6Rewrites[0].old {
		t.Errorf("a second run rewrote %s: %q", v6Rewrites[0].name, got)
	}
	// Running it again on rows that already carry the new text changes nothing.
	set(v6Rewrites[0].name, v6Rewrites[0].new, true)
	clearFlags("intercept_default_rules_v6")
	seedV6()
	for _, u := range v6Rewrites {
		if got := read(u.name).pattern; got != u.new {
			t.Errorf("%s: a rerun changed the pattern to %q", u.name, got)
		}
	}

	// An operator-edited rule is not overwritten, for each of the rows.
	const edited = `(?i)operator-edit`
	for _, u := range v6Rewrites {
		set(u.name, edited, true)
	}
	clearFlags("intercept_default_rules_v6")
	seedV6()
	for _, u := range v6Rewrites {
		if got := read(u.name); got.pattern != edited || !got.enabled {
			t.Errorf("%s: an operator-edited rule was changed: %+v", u.name, got)
		}
	}

	// A disabled rule gets the new text and stays disabled, for each of the
	// rows.
	for _, u := range v6Rewrites {
		set(u.name, u.old, false)
	}
	clearFlags("intercept_default_rules_v6")
	seedV6()
	for _, u := range v6Rewrites {
		if got := read(u.name); got.pattern != u.new || got.enabled {
			t.Errorf("%s: got %+v, want the widened pattern, still disabled", u.name, got)
		}
	}

	// A row still on the pre-v4 text: v4 then v6 run in the same start and the
	// row ends on the widened text.
	const v2Name = "[built-in] Destructive system commands"
	set(v2Name, oldDestructiveSystemCommandsPattern, true)
	clearFlags("intercept_default_rules_v4", "intercept_default_rules_v6")
	if err := d.seedDefaultInterceptRulesV4(); err != nil {
		t.Fatal(err)
	}
	seedV6()
	if got := read(v2Name).pattern; got != destructiveSystemCommandsPattern {
		t.Errorf("pre-v4 text after v4 and v6: %q, want the widened pattern", got)
	}
}

// A fresh install gets the widened text from the seed literals directly, and
// the v6 seed never recreates a row the operator deleted.
func TestSeedDefaultInterceptRulesV6FreshInstall(t *testing.T) {
	dsn, dbName := scratchDSN(t, "seedv6")
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close(); dropScratchDB(t, dbName) })
	for _, u := range v6Rewrites {
		var patterns []string
		rows, err := d.Query(`SELECT pattern FROM intercept_rules WHERE name=$1`, u.name)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				t.Fatal(err)
			}
			patterns = append(patterns, p)
		}
		rows.Close()
		if len(patterns) != 1 || patterns[0] != u.new {
			t.Errorf("%s: fresh install has %q, want one row with the widened pattern", u.name, patterns)
		}
	}
	const name = "[built-in] Kill all processes"
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v6'`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV6(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("v6 recreated a deleted rule: %d rows", n)
	}
}
