package db

import "testing"

func TestNormalizeWorkspace(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "asoc"},
		{"asoc", "asoc"},
		{"ASOC", "asoc"},
		{"soc", "soc"},
		{" SOC ", "soc"},
		{"poc", "poc"},
		{"POC", "poc"},
		{"unknown", "asoc"},
	}
	for _, tc := range cases {
		if got := NormalizeWorkspace(tc.in); got != tc.want {
			t.Fatalf("NormalizeWorkspace(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
