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
