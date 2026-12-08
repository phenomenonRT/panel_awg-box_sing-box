package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchSubscriptionPicksRichestAnswer(t *testing.T) {
	link := "socks://a.example:1080#a\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "sing-box") {
			w.Write([]byte(link + "socks://b.example:1080#b\n"))
			return
		}
		w.Write([]byte(link))
	}))
	defer srv.Close()
	got, err := fetchSubscription(context.Background(), srv.Client(), srv.URL, autoSubAgents)
	if err != nil || len(got.Nodes) != 2 || got.UserAgent != "sing-box 1.15.0" {
		t.Fatalf("%v %+v", err, got)
	}
	got, err = fetchSubscription(context.Background(), srv.Client(), srv.URL, []string{"x"})
	if err != nil || len(got.Nodes) != 1 || got.UserAgent != "x" {
		t.Fatalf("%v %+v", err, got)
	}
}
