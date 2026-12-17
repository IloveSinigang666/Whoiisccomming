package main

import "testing"

func TestPlaceholdersN(t *testing.T) {
	cases := []struct {
		n, cols int
		want    string
	}{
		{1, 8, "($1,$2,$3,$4,$5,$6,$7,$8)"},
		{2, 8, "($1,$2,$3,$4,$5,$6,$7,$8),($9,$10,$11,$12,$13,$14,$15,$16)"},
		{1, 6, "($1,$2,$3,$4,$5,$6)"},
		{3, 1, "($1),($2),($3)"},
	}
	for _, c := range cases {
		if got := placeholdersN(c.n, c.cols); got != c.want {
			t.Errorf("placeholdersN(%d,%d) =\n  %s\nwant:\n  %s", c.n, c.cols, got, c.want)
		}
	}
}
