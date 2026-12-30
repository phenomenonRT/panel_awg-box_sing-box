package main

import "testing"

func TestVersionFrom(t *testing.T) {
	for _, c := range [][3]string{
		{"dev", "v0.1.101", "0.1.101"},
		{"dev", "v0.1.101-dev.6", "0.1.101-dev.6"},
		{"dev", "v0.1.101-dev.6.0.20261230090000-0123456789ab", "dev"},
		{"dev", "v0.1.101+dirty", "dev"},
		{"dev", "(devel)", "dev"},
		{"0.1.99", "v0.1.101", "0.1.99"},
	} {
		if got := versionFrom(c[0], c[1]); got != c[2] {
			t.Errorf("%v: %s", c, got)
		}
	}
}
