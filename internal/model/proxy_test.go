package model

import (
	"strings"
	"testing"
)

func TestValidateProxies(t *testing.T) {
	check := func(want string, p ...ProxyServer) {
		t.Helper()
		s := Default()
		s.Proxies = p
		var got []string
		for _, i := range s.Validate() {
			if i.Level == "error" {
				got = append(got, i.Message)
			}
		}
		all := strings.Join(got, "; ")
		if (want == "") != (all == "") || !strings.Contains(all, want) {
			t.Errorf("ожидалось %q, получено %q", want, all)
		}
	}
	ok := ProxyServer{Name: "a", Type: "socks", Port: 1080, Username: "u", Password: "p"}
	check("", ok)
	check("занят", ok, ProxyServer{Name: "b", Type: "http", Port: 1080})
	check("занят", ProxyServer{Name: "b", Type: "http", Port: 7890})
	check("порт", ProxyServer{Name: "b", Type: "http"})
	check("вместе", ProxyServer{Name: "b", Type: "http", Port: 8000, Username: "u"})
	check("тип", ProxyServer{Name: "b", Type: "ftp", Port: 8000})
	check("", ok, ProxyServer{Name: "b", Type: "ftp", Disabled: true})
}
