package server

import (
	"slices"
	"testing"
)

func TestProbeKeyTable(t *testing.T) {
	cases := []struct {
		name string
		cmd  string
		want []string
	}{
		// Non-recon commands pass untouched.
		{name: "ls", cmd: "ls -la", want: nil},
		{name: "grep", cmd: "grep -rn password .", want: nil},
		{name: "python", cmd: "python3 exploit.py https://x/", want: nil},
		{name: "cat without recon", cmd: "cat results.txt | jq .", want: nil},

		// curl GET matching across output/timeout/silence/cd/tee variations.
		{
			name: "curl plain",
			cmd:  "curl https://x/",
			want: []string{"curl https://x/"},
		},
		{
			name: "curl silent -D a.txt",
			cmd:  "curl -sS -D a.txt https://x/",
			want: []string{"curl https://x/"},
		},
		{
			name: "curl -s -D b.txt",
			cmd:  "curl -s -D b.txt https://x/",
			want: []string{"curl https://x/"},
		},
		{
			name: "curl timeout wrapper and cd prefix",
			cmd:  "cd /tmp/work && timeout 20 curl -sS -m 10 --connect-timeout 5 -D hdr.txt https://x/ | tee body.html",
			want: []string{"curl https://x/"},
		},
		{
			name: "curl redirect output and -q -v -O",
			cmd:  "curl -q -v -O -o /dev/null https://x/ > out.txt 2>&1",
			want: []string{"curl https://x/"},
		},
		{
			name: "curl -X GET equals plain curl",
			cmd:  "curl -X GET https://x/",
			want: []string{"curl https://x/"},
		},
		{
			name: "curl -I equals -X HEAD",
			cmd:  "curl -s -I https://x/",
			want: []string{"curl -X=HEAD https://x/"},
		},
		{
			name: "curl -X HEAD",
			cmd:  "curl -s -X HEAD https://x/",
			want: []string{"curl -X=HEAD https://x/"},
		},
		{
			name: "curl bundled flags keep meaningful -L -k",
			cmd:  "curl -sSkL https://x/",
			want: []string{"curl -L -k https://x/"},
		},
		{
			name: "curl URL without trailing slash matches slash",
			cmd:  "curl -s https://X",
			want: []string{"curl https://x/"},
		},
		{
			name: "curl different paths differ",
			cmd:  "curl -s https://x/admin",
			want: []string{"curl https://x/admin"},
		},

		// curl/wget non-GET rejected (not keyed).
		{name: "curl POST -X", cmd: "curl -s -X POST https://x/login", want: nil},
		{name: "curl -XPOST bundled", cmd: "curl -s -XPOST https://x/login", want: nil},
		{name: "curl -d", cmd: "curl -s -d 'user=a' https://x/login", want: nil},
		{name: "curl --data-raw", cmd: "curl --data-raw '{\"a\":1}' https://x/api", want: nil},
		{name: "curl -F", cmd: "curl -F file=@a.txt https://x/upload", want: nil},
		{name: "curl -T", cmd: "curl -T a.txt https://x/put", want: nil},
		{name: "curl --json", cmd: "curl --json '{\"a\":1}' https://x/api", want: nil},
		{name: "wget --post-data", cmd: "wget --post-data='a=1' https://x/login", want: nil},

		// wget GET keyed, output/timeout stripped.
		{
			name: "wget GET",
			cmd:  "wget -q -T 10 -O out.html https://x/",
			want: []string{"wget https://x/"},
		},

		// nmap port variations & output flags.
		{
			name: "nmap -p-",
			cmd:  "nmap -p- h",
			want: []string{"nmap -p- h"},
		},
		{
			name: "nmap -p80",
			cmd:  "nmap -p80 h",
			want: []string{"nmap -p=80 h"},
		},
		{
			name: "nmap -p 80 with -oA and -vv",
			cmd:  "nmap -vv -oA scan -p 80 h",
			want: []string{"nmap -p=80 h"},
		},
		{
			name: "nmap -sS preserved and targets sorted",
			cmd:  "nmap -sS -p 443,80 b.example a.example",
			want: []string{"nmap -p=443,80 -sS a.example b.example"}, // sorted comma ports: 443,80 lexicographically
		},

		// Loop bodies with shell variables are not keyable.
		{
			name: "for loop with $p",
			cmd:  "for p in admin login api; do curl -s https://x/$p; done",
			want: nil,
		},
		{
			name: "double-quoted $u in loop",
			cmd:  `while read u; do httpx -u "$u" -silent; done < urls.txt`,
			want: nil,
		},
		{
			name: "pipeline stdin without target",
			cmd:  "cat urls.txt | httpx -silent",
			want: nil,
		},

		// Compound commands split into separate keys.
		{
			name: "compound command splits recon segments",
			cmd:  "cd /work && curl -s https://x/ ; nmap -p80 h | tee nmap.txt",
			want: []string{"curl https://x/", "nmap -p=80 h"},
		},
		{
			name: "compound loop plus static probe keeps static probe only",
			cmd:  "for p in a b; do curl -s https://x/$p; done && curl -s https://x/robots.txt",
			want: []string{"curl https://x/robots.txt"},
		},
		{
			name: "comments are stripped",
			cmd:  "nmap -p 80 h # scan the host",
			want: []string{"nmap -p=80 h"},
		},
		{
			name: "single-quoted dollar is literal",
			cmd:  "curl -s 'https://x/$p'",
			want: []string{"curl https://x/$p"},
		},
		{
			name: "double-quoted dollar is a variable",
			cmd:  `curl -s "https://x/$p"`,
			want: nil,
		},
		{
			name: "redirects are stripped",
			cmd:  "curl -s https://x/ >/dev/null 2>&1",
			want: []string{"curl https://x/"},
		},
		{
			name: "env assignments and env wrapper are stripped",
			cmd:  "FOO=1 env BAR=2 timeout 10 curl -s https://x/",
			want: []string{"curl https://x/"},
		},
		{
			name: "newlines split segments",
			cmd:  "cd /w\ncurl -s https://x/",
			want: []string{"curl https://x/"},
		},

		// Other fixed recon tools.
		{
			name: "openssl s_client",
			cmd:  "echo | openssl s_client -connect h:443 2>/dev/null",
			want: []string{"openssl s_client h:443"},
		},
		{
			name: "openssl non-s_client ignored",
			cmd:  "openssl x509 -in cert.pem -text -noout",
			want: nil,
		},
		{
			name: "nuclei preserves -s severity",
			cmd:  "nuclei -u https://x/ -s critical,high -silent -o out.txt",
			want: []string{"nuclei -s=critical,high https://x/"},
		},
		{
			name: "subfinder",
			cmd:  "subfinder -d Example.COM -silent -o subs.txt",
			want: []string{"subfinder example.com"},
		},
		{
			name: "ffuf",
			cmd:  "ffuf -s -u https://x/FUZZ -w /usr/share/wordlists/common.txt -o res.json",
			want: []string{"ffuf -w=/usr/share/wordlists/common.txt https://x/FUZZ"},
		},
		{
			name: "gobuster dir",
			cmd:  "gobuster dir -q -u https://x/ -w list.txt -o gb.txt",
			want: []string{"gobuster -w=list.txt dir https://x/"},
		},
		{
			name: "testssl.sh normalized to testssl",
			cmd:  "./testssl.sh --quiet -oJ out.json https://x:8443",
			want: []string{"testssl https://x:8443/"},
		},
		{
			name: "sslscan",
			cmd:  "sslscan --quiet --xml=scan.xml h:443",
			want: []string{"sslscan h:443"},
		},
		{
			name: "whatweb",
			cmd:  "whatweb -q https://x/",
			want: []string{"whatweb https://x/"},
		},
		{
			name: "wafw00f",
			cmd:  "wafw00f -v -o out.txt https://x/",
			want: []string{"wafw00f https://x/"},
		},
		{
			name: "feroxbuster",
			cmd:  "feroxbuster --silent -u https://x/ -w list.txt -o out.txt",
			want: []string{"feroxbuster -w=list.txt https://x/"},
		},
		{
			name: "dirsearch",
			cmd:  "dirsearch -q -u https://x/ -e php,html --output=ds.txt",
			want: []string{"dirsearch -e=php,html https://x/"},
		},
		{
			name: "masscan",
			cmd:  "masscan -p80,443 --rate 1000 -oJ out.json 198.51.100.0/24",
			want: []string{"masscan --rate=1000 -p=443,80 198.51.100.0/24"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := probeKey(tc.cmd)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("probeKey(%q) = %#v, want %#v", tc.cmd, got, tc.want)
			}
		})
	}
}

func TestProbeKeyComparisons(t *testing.T) {
	samePairs := [][2]string{
		{
			"curl -sS -D a.txt https://x/",
			"curl -s -D b.txt https://x/",
		},
		{
			"timeout 20 curl -sS -D a.txt https://x/",
			"cd /tmp/run && curl -s -m 15 --connect-timeout 5 https://x/ | tee out.txt",
		},
		{
			"nmap -p 80 h",
			"nmap -p80 -oN scan.nmap -vv h",
		},
		{
			"curl -s -L -k https://x/",
			"curl -kL https://x/",
		},
	}
	for _, p := range samePairs {
		k1, k2 := probeKey(p[0]), probeKey(p[1])
		if len(k1) == 0 || !slices.Equal(k1, k2) {
			t.Fatalf("expected equal probe keys:\n  %q -> %#v\n  %q -> %#v", p[0], k1, p[1], k2)
		}
	}

	diffPairs := [][2]string{
		{
			"nmap -p- h",
			"nmap -p80 h",
		},
		{
			"curl -s https://x/",
			"curl -s https://x/admin",
		},
		{
			"curl -s https://x/",
			"curl -s -I https://x/",
		},
	}
	for _, p := range diffPairs {
		k1, k2 := probeKey(p[0]), probeKey(p[1])
		if slices.Equal(k1, k2) {
			t.Fatalf("expected different probe keys:\n  %q -> %#v\n  %q -> %#v", p[0], k1, p[1], k2)
		}
	}
}
