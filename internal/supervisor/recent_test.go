package supervisor

import (
	"fmt"
	"testing"
)

func TestConnErrorsCollectFailures(t *testing.T) {
	r := &ConnErrors{}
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
	if c.Count != 3 || c.Via != "direct" || c.IP != "95.163.218.220" || c.Port != "443" || c.Kind != ConnKindNet {
		t.Fatalf("неверная запись: %+v", c)
	}
	if c.Error == "" || c.Raw == "" {
		t.Fatalf("нужны и понятная причина, и исходная ошибка: %+v", c)
	}
}

func TestConnErrorsKindsAndProxyOutbound(t *testing.T) {
	r := &ConnErrors{}
	r.AddLog("ERROR connection: open connection to example.com:443 using outbound/Reality-1[Reality-1]: dial tcp 1.2.3.4:443: i/o timeout")
	c := r.List()[0]
	if c.Via != "proxy" || c.Out != "Reality-1" || c.Kind != ConnKindTimeout || c.IP != "" || c.Dest != "example.com" {
		t.Fatalf("%+v", c)
	}
}

func TestConnErrorsKeepLast30(t *testing.T) {
	r := &ConnErrors{}
	for i := 0; i < connErrMax+10; i++ {
		r.AddLog(fmt.Sprintf("ERROR open connection to 10.0.0.%d:443 using outbound/direct[direct]: dial tcp: i/o timeout", i))
	}
	got := r.List()
	if len(got) != connErrMax || got[0].Dest != fmt.Sprintf("10.0.0.%d", connErrMax+9) {
		t.Fatalf("список должен держать последние %d: %d, первый %s", connErrMax, len(got), got[0].Dest)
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

func TestDNSLookupIP(t *testing.T) {
	d := NewDNSLog(100)
	d.entries = append(d.entries, &DNSEntry{Client: "192.168.3.10", Domain: "vk.com", Answers: []string{"95.163.218.220", "1.1.1.1"}})
	d.entries = append(d.entries, &DNSEntry{Client: "192.168.3.11", Domain: "other.test", Answers: []string{"195.163.218.2200"}})
	dom, cl := d.LookupIP("95.163.218.220")
	if dom != "vk.com" || cl != "192.168.3.10" {
		t.Fatalf("%q %q", dom, cl)
	}
	if dom, _ := d.LookupIP("5.163.218.220"); dom != "" {
		t.Fatal("поиск по IP должен быть точным, а не по подстроке")
	}
}

func TestHostMapFillsDomainWithoutDNSLog(t *testing.T) {
	h := &HostMap{}
	h.Note("95.163.218.220", "vk.com", "192.168.3.10")
	h.Note("1.2.3.4", "", "192.168.3.10")        // без имени не запоминается
	h.Note("5.6.7.8", "5.6.7.8", "192.168.3.10") // имя-IP не считается именем
	if d, c := h.Lookup("95.163.218.220"); d != "vk.com" || c != "192.168.3.10" {
		t.Fatalf("%q %q", d, c)
	}
	if d, _ := h.Lookup("1.2.3.4"); d != "" {
		t.Fatal("пустое имя не должно запоминаться")
	}
	if d, _ := h.Lookup("5.6.7.8"); d != "" {
		t.Fatal("IP вместо имени не должен запоминаться")
	}
	var nilMap HostMap
	if d, _ := nilMap.Lookup("9.9.9.9"); d != "" {
		t.Fatal("пустая карта")
	}
}

func TestConnErrorsUDPListenFailure(t *testing.T) {
	r := &ConnErrors{}
	line := "ERROR [1 1s] connection: listen packet connection using  using outbound/direct[direct]: listen udp4 :0: no route to internet"
	if !IsConnFailure(line) {
		t.Fatal("ошибка UDP-сокета должна распознаваться")
	}
	r.AddLog(line)
	r.AddLog(line)
	got := r.List()
	if len(got) != 1 || got[0].Count != 2 || got[0].Via != "direct" || got[0].Kind != ConnKindNet || got[0].Dest != udpDest {
		t.Fatalf("%+v", got)
	}
	a := &Alerts{}
	a.Add(line)
	if len(a.List()) != 0 {
		t.Fatal("такая ошибка не должна попадать в колокольчик")
	}
}
