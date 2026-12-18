package supervisor

import (
	"fmt"
	"testing"
)

func TestRecentCollectsConnFailures(t *testing.T) {
	r := &Recent{}
	line := "+0300 2026-12-18 14:40:04 ERROR [123 1.2s] connection: open connection to 95.163.218.220:443 using outbound/direct[direct]: dial tcp 95.163.218.220:443: connect: no route to host"
	if !IsConnFailure(line) {
		t.Fatal("строка должна распознаваться как ошибка соединения")
	}
	for i := 0; i < 3; i++ {
		r.AddLog(line)
	}
	got := r.List()
	if len(got) != 1 {
		t.Fatalf("одинаковые ошибки сливаются в одну строку: %+v", got)
	}
	c := got[0]
	if c.Count != 3 || c.Via != "direct" || c.OK || c.IP != "95.163.218.220" || c.Port != "443" {
		t.Fatalf("неверная запись: %+v", c)
	}
	if c.Error == "" || c.Raw == "" {
		t.Fatalf("нужны и понятный текст, и исходная ошибка: %+v", c)
	}
}

func TestRecentKeepsFailuresLongerThanSuccesses(t *testing.T) {
	r := &Recent{}
	r.AddLog("ERROR open connection to 1.2.3.4:443 using outbound/direct[direct]: dial tcp: i/o timeout")
	for i := 0; i < recentMax+20; i++ {
		r.Seen(fmt.Sprintf("h%d.example", i), "", "443", "direct", "final", true)
	}
	got := r.List()
	if len(got) != recentMax {
		t.Fatalf("всего должно быть %d, а их %d", recentMax, len(got))
	}
	found := false
	for _, c := range got {
		if !c.OK && c.Dest == "1.2.3.4" {
			found = true
		}
	}
	if !found {
		t.Fatal("ошибка вытеснена успешными соединениями")
	}
}

func TestAlertsSkipConnFailures(t *testing.T) {
	a := &Alerts{}
	a.Add("ERROR [1 1s] connection: open connection to 1.2.3.4:443 using outbound/direct[direct]: dial tcp 1.2.3.4:443: i/o timeout")
	if len(a.List()) != 0 {
		t.Fatal("ошибки открытия соединений не должны попадать в колокольчик")
	}
	a.Add("ERROR [1 1s] something else broke")
	if len(a.List()) != 1 {
		t.Fatal("остальные ошибки остаются в колокольчике")
	}
}

func TestNoteRecentFromClash(t *testing.T) {
	s := &Supervisor{Recent: &Recent{}}
	conns := []clashConn{
		{ID: "a", Chains: []string{"direct"}, Rule: "final"},
		{ID: "b", Chains: []string{"Reality-1", "Группа", "Proxy"}, Rule: "rule_set", RulePayload: "geosite-youtube"},
	}
	conns[0].Metadata.Host = "ya.ru"
	conns[0].Metadata.DestinationPort = "443"
	conns[1].Metadata.DestinationIP = "8.8.8.8"
	conns[1].Metadata.DestinationPort = float64(53)
	s.noteRecent(conns, map[string]connRec{}, map[string]bool{"Reality-1": true}, map[string]bool{"Группа": true, "Proxy": true})
	got := s.Recent.List()
	if len(got) != 2 {
		t.Fatalf("ожидалось 2 записи: %+v", got)
	}
	byDest := map[string]Conn{}
	for _, c := range got {
		byDest[c.Dest] = c
	}
	if c := byDest["ya.ru"]; c.Via != "direct" || c.Port != "443" || !c.OK {
		t.Fatalf("ya.ru: %+v", c)
	}
	if c := byDest["8.8.8.8"]; c.Via != "proxy" || c.Out != "Reality-1" || c.Port != "53" || c.Rule != "rule_set geosite-youtube" {
		t.Fatalf("8.8.8.8: %+v", c)
	}
	// те же соединения во втором опросе не считаются заново
	prev := map[string]connRec{"a": {}, "b": {}}
	s.noteRecent(conns, prev, nil, nil)
	if n := s.Recent.List()[0].Count; n != 1 {
		t.Fatalf("повторный опрос не должен увеличивать счётчик: %d", n)
	}
}
