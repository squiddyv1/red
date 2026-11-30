package db

import "testing"

func TestInPlaceholders(t *testing.T) {
	cases := []struct {
		name  string
		start int
		n     int
		want  string
	}{
		{"one at base one", 1, 1, "$1"},
		{"three at base one", 1, 3, "$1,$2,$3"},
		{"one at offset base", 2, 1, "$2"},
		{"three at offset base", 2, 3, "$2,$3,$4"},
		{"none", 5, 0, ""},
	}
	for _, tc := range cases {
		if got := inPlaceholders(tc.start, tc.n); got != tc.want {
			t.Errorf("%s: inPlaceholders(%d, %d) = %q, want %q", tc.name, tc.start, tc.n, got, tc.want)
		}
	}
}
