package supervisor

import (
	"context"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"corepanel/internal/model"
)

func TestOtherSubnet(t *testing.T) {
	old := lookupHost
	lookupHost = func(_ context.Context, h string) ([]string, error) {
		return map[string][]string{"x.example": {"203.0.113.77"}, "fake.example": {"198.18.0.5"}}[h], nil
	}
	t.Cleanup(func() { lookupHost = old })
	set := model.Default()
	set.Nodes = []model.Node{{Name: "a", Server: "203.0.113.5"}, {Name: "b", Server: "x.example"},
		{Name: "c", Server: "198.51.100.1"}, {Name: "d", Server: "fake.example"}}
	got := otherSubnet(context.Background(), set, []string{"a", "b", "c", "d", "direct"}, "a")
	if !slices.Equal(got, []string{"c", "d", "direct"}) {
		t.Fatalf("другие подсети: %v", got)
	}
	if otherSubnet(context.Background(), set, []string{"c"}, "a") != nil {
		t.Fatal("отсеивать некого")
	}
}

func TestFailoverAvoidsSubnet(t *testing.T) {
	r := newRig(t, "failover", false)
	r.set.Monitor.AvoidSubnet = true
	servers := map[string]string{"a": "198.51.100.1", "b": "203.0.113.1", "c": "203.0.113.2"}
	for i := range r.set.Nodes {
		r.set.Nodes[i].Server = servers[r.set.Nodes[i].Name]
	}
	st := &failoverState{}
	r.sup.failoverStep(context.Background(), r.set, r.g, st) // b
	r.kill("b")
	r.sup.failoverStep(context.Background(), r.set, r.g, st)
	if r.now != "a" {
		t.Fatalf("c в той же подсети, что отказавший b: выбран %s", r.now)
	}
}

func TestTunnelOpen(t *testing.T) {
	old := diagWait
	diagWait = 500 * time.Millisecond
	t.Cleanup(func() { diagWait = old })
	serve := func(hold bool) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					c.Read(make([]byte, 512))
					io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
					if hold {
						time.Sleep(2 * time.Second)
					}
				}()
			}
		}()
		return l.Addr().String()
	}
	if open, err := tunnelOpen(serve(true), "h:1"); err != nil || !open {
		t.Fatal("соединение держится — порт открыт", err)
	}
	if open, err := tunnelOpen(serve(false), "h:1"); err != nil || open {
		t.Fatal("закрыто сразу — порт не открывается", err)
	}
}
