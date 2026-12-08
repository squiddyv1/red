package config

import (
	"strings"
	"testing"
)

// Every form a PostgreSQL DSN can carry a password in must lose it before the
// DSN reaches a ping error or the startup config snapshot.
func TestRedactMasksEveryDSNPasswordForm(t *testing.T) {
	cases := []struct{ in, secret string }{
		{"postgres://u:secret@localhost:5432/d?sslmode=require", "secret"},
		{"postgresql://localhost/d?password=secret&sslmode=require", "secret"},
		{"host=localhost user=u password=secret dbname=d", "secret"},
		{"host=localhost password='p a ss' dbname=d", "p a ss"},
		{"not a dsn password=stillsecret", "stillsecret"},
		// A password with an unencoded # / ? or % makes url.Parse fail.
		{"postgres://u:pa#ss@localhost:5432/d?sslmode=disable", "pa#ss"},
		{"postgres://u:pa/ss@localhost/d", "pa/ss"},
		{"postgresql://u:50%off@localhost/d", "50%off"},
		{"postgres://u:a?b@localhost/d", "a?b"},
	}
	for _, c := range cases {
		got := Redact(c.in)
		if strings.Contains(got, c.secret) {
			t.Errorf("Redact(%q)=%q still contains %q", c.in, got, c.secret)
		}
	}
}

// A userinfo without a password, a secret in the fragment, and the pgpassword,
// passwd and auth keys are masked; host, port, database and the other
// parameters stay readable.
func TestRedactTokenUserinfoFragmentAndKeys(t *testing.T) {
	exact := []struct{ name, in, want string }{
		{"token-only userinfo", "postgres://s3cr3ttoken@db.example:5432/app?sslmode=require", "postgres://%2A%2A%2A%2A@db.example:5432/app?sslmode=require"},
		{"plain user name", "postgres://postgres@db.example/app", "postgres://%2A%2A%2A%2A@db.example/app"},
		{"token-only userinfo, https", "https://ghp_xxx@github.com/x", "https://%2A%2A%2A%2A@github.com/x"},
		{"token-only userinfo, unparseable", "https://tok%zz@git.example/x", "https://****@git.example/x"},
		{"user name kept beside a password", "postgres://u:pw@db.example/app", "postgres://u:%2A%2A%2A%2A@db.example/app"},
		{"access_token fragment", "https://app.example/cb#access_token=abc123&token_type=bearer", "https://app.example/cb#access_token=****&token_type=bearer"},
		{"semicolon fragment", "https://app.example/cb#a=1;access_token=abc123", "https://app.example/cb#a=1;access_token=****"},
		{"token fragment", "postgres://db.example/app?sslmode=require#token=t0k", "postgres://db.example/app?sslmode=require#token=****"},
		{"plain fragment", "https://app.example/docs#section-2", "https://app.example/docs#section-2"},
		{"pgpassword keyword", "host=db.example port=5432 dbname=app pgpassword=pgsecret", "host=db.example port=5432 dbname=app pgpassword=****"},
		{"PASSWD keyword", "host=db.example PASSWD='p w' dbname=app", "host=db.example passwd=**** dbname=app"},
		{"auth keyword", "host=db.example auth=tok3n dbname=app", "host=db.example auth=**** dbname=app"},
		{"no secret keyword", "host=db.example oauth_client=web dbname=app", "host=db.example oauth_client=web dbname=app"},
	}
	for _, tc := range exact {
		t.Run(tc.name, func(t *testing.T) {
			if got := Redact(tc.in); got != tc.want {
				t.Fatalf("Redact(%q) = %q; want %q", tc.in, got, tc.want)
			}
		})
	}
	query := []struct {
		name, in, secret string
		keep             []string
	}{
		{"PGPASSWORD query", "postgres://db.example:5432/app?PGPASSWORD=pgsecret&application_name=api", "pgsecret", []string{"db.example:5432/app", "application_name=api"}},
		{"passwd and auth query", "postgresql://db.example/app?passwd=pw1&auth=tok2&sslmode=disable", "pw1", []string{"db.example/app", "sslmode=disable"}},
		{"auth query", "postgresql://db.example/app?Auth=tok2", "tok2", []string{"db.example/app", "Auth="}},
	}
	for _, tc := range query {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.in)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("Redact(%q) = %q; want %q masked", tc.in, got, tc.secret)
			}
			for _, k := range tc.keep {
				if !strings.Contains(got, k) {
					t.Fatalf("Redact(%q) = %q; want %q kept", tc.in, got, k)
				}
			}
		})
	}
}

// Escaped values and malformed URLs: keyword redaction consumes escapes, and a
// URL that cannot be parsed fails closed instead of leaking its userinfo.
func TestRedactEscapedAndMalformedPasswords(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"quoted apostrophe", `host=localhost password='pa\'ss' dbname=d`, `host=localhost password=**** dbname=d`},
		{"unquoted space", `host=localhost password=pa\ ss dbname=d`, `host=localhost password=**** dbname=d`},
		{"escaped backslash", `password='pa\\ss' host=localhost`, `password=**** host=localhost`},
		{"escaped quote", `password="pa\"ss" host=localhost`, `password=**** host=localhost`},
		{"unterminated quoted password", `password='pa ss dbname=d`, `password=****`},
		{"trailing escape", `password=pa\`, `password=****`},
		{"multiple passwords", `password='one\'suffix' password=two\ suffix host=h`, `password=**** password=**** host=h`},
		{"opaque URL", `postgres:user:secret@host`, `postgres:[redacted]`},
		{"opaque URL query", `postgresql:user:secret@host?password=more`, `postgresql:[redacted]`},
		{"malformed url bad percent escape", `postgres://artex:p%ssSecret@db:5432/artex`, `postgres://[redacted]`},
		{"malformed postgresql url bad port", `postgresql://artex:TopSecret!@db:badport/artex`, `postgres://[redacted]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Redact(tc.in); got != tc.want {
				t.Fatalf("Redact(%q) = %q; want %q", tc.in, got, tc.want)
			}
		})
	}
}

// Unicode case folding can change a key's byte length (the Kelvin sign K folds
// to "k"), so a folded secret key must still be masked.
func TestRedactFoldedSecretParamKey(t *testing.T) {
	in := "postgres://db.example/app?to\u212aen=t0k9"
	if got := Redact(in); strings.Contains(got, "t0k9") {
		t.Fatalf("Redact(%q) = %q; want the token masked", in, got)
	}
}
