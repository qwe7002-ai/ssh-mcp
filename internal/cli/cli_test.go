package cli

import "testing"

func TestParseUserHost(t *testing.T) {
	cases := []struct {
		in       string
		wantUser string
		wantHost string
	}{
		{"alice@example.com", "alice", "example.com"},
		{"example.com", "", "example.com"},
		{"root@10.0.0.1", "root", "10.0.0.1"},
		{"user@host@weird", "user@host", "weird"},
		{"@host", "", "host"},
		{"", "", ""},
	}
	for _, c := range cases {
		u, h := parseUserHost(c.in)
		if u != c.wantUser || h != c.wantHost {
			t.Errorf("parseUserHost(%q) = (%q, %q), want (%q, %q)", c.in, u, h, c.wantUser, c.wantHost)
		}
	}
}
