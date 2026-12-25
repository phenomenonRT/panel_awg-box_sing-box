package firewall

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"

	"corepanel/internal/model"
)

func baseSpec(mode, be string) *Spec {
	return &Spec{Mode: mode, Backend: be, RedirPort: 7892, TProxyPort: 7893, DNSPort: 1053,
		LANIfaces: []string{"br-lan"}, Include: []string{"192.168.1.50", "192.168.1.64/26"}, Exclude: []string{"192.168.1.10"},
		BypassDst: []string{"203.0.113.0/24"}, FwMark: 1, RouteTable: 100}
}

func TestNftRedirect(t *testing.T) {
	sc, err := Generate(baseSpec("redirect", "nft"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"table ip corepanel", `iifname != { "br-lan" } return`, "fib daddr type local return",
		"ip saddr @skip_src return", "ip saddr != @only_src return", "redirect to :7892", "th dport 53 redirect to :1053", "203.0.113.0/24",
	} {
		if !strings.Contains(sc.Up, want) {
			t.Errorf("в nft-скрипте нет %q", want)
		}
	}
	if !strings.Contains(sc.Down, "nft delete table ip corepanel") {
		t.Error("нет снятия таблицы")
	}
	checkNft(t, sc.Up)
}

func TestNftTproxy(t *testing.T) {
	sc, _ := Generate(baseSpec("tproxy", "nft"))
	for _, want := range []string{"tproxy to :7893", "socket transparent 1", "ip rule add fwmark 1 lookup 100", "ip route replace local 0.0.0.0/0 dev lo table 100"} {
		if !strings.Contains(sc.Up, want) {
			t.Errorf("нет %q", want)
		}
	}
	if !strings.Contains(sc.Down, "ip rule del fwmark 1") {
		t.Error("tproxy: нет удаления ip rule")
	}
	checkNft(t, sc.Up)
}

func TestIptables(t *testing.T) {
	sc, _ := Generate(baseSpec("redirect", "iptables"))
	for _, want := range []string{
		"-t nat -N COREPANEL", "REDIRECT --to-ports 7892", "-i br-lan -s 192.168.1.50 -j COREPANEL",
		"-s 192.168.1.10 -j RETURN", "--dport 53 -j REDIRECT --to-ports 1053", "-d 203.0.113.0/24 -j RETURN",
	} {
		if !strings.Contains(sc.Up, want) {
			t.Errorf("нет %q\n%s", want, sc.Up)
		}
	}
	tp, _ := Generate(baseSpec("tproxy", "iptables"))
	if !strings.Contains(tp.Up, "-j TPROXY --on-port 7893 --tproxy-mark 0x1/0x1") {
		t.Error("нет TPROXY")
	}
	// каждая строка снятия должна быть безопасна под sh -e
	for _, l := range strings.Split(strings.TrimSpace(sc.Down), "\n") {
		if !strings.HasPrefix(l, "while ") && !strings.HasSuffix(l, "|| true") {
			t.Errorf("строка снятия может оборвать скрипт: %q", l)
		}
	}
}

func TestRejectsShellInjection(t *testing.T) {
	sp := baseSpec("redirect", "nft")
	sp.LANIfaces = []string{`br-lan"; rm -rf / #`}
	if _, err := Generate(sp); err == nil {
		t.Error("имя интерфейса с кавычками должно быть отклонено")
	}
	sp = baseSpec("redirect", "iptables")
	sp.Exclude = []string{"1.2.3.4; reboot"}
	if _, err := Generate(sp); err == nil {
		t.Error("мусор вместо IP должен быть отклонён")
	}
}

// checkNft проверяет синтаксис, если nft доступен и разрешён в песочнице.
func checkNft(t *testing.T, up string) {
	t.Helper()
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft не установлен")
	}
	start := strings.Index(up, "<<'COREPANEL_EOF'\n")
	end := strings.Index(up, "COREPANEL_EOF\n"+"")
	_ = end
	body := up[start+len("<<'COREPANEL_EOF'\n"):]
	body = body[:strings.Index(body, "COREPANEL_EOF")]
	cmd := exec.Command("nft", "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(body)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "Operation not permitted") || strings.Contains(string(out), "Permission denied") {
			t.Skipf("nft -c недоступен в этой среде: %s", out)
		}
		t.Fatalf("nft -c: %v\n%s\n--- скрипт ---\n%s", err, out, body)
	}
}

func TestNftTProxyWithoutSocketModule(t *testing.T) {
	sp := baseSpec("tproxy", "nft")
	sp.NoSocketMatch = true
	sc, err := Generate(sp)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sc.Up, "socket transparent") {
		t.Errorf("без nft_socket правило socket transparent выводиться не должно:\n%s", sc.Up)
	}
	if !strings.Contains(sc.Up, "tproxy to :7893") {
		t.Errorf("правило tproxy должно остаться:\n%s", sc.Up)
	}
}

func TestIfaceRoutes(t *testing.T) {
	s := model.Default()
	s.Ifaces = []model.Iface{{Name: "vpn1", Address: "172.20.1.1/30", Outbound: "x", Sources: []string{"192.168.1.50", "192.168.1.64/28", "evil; rm -rf /", "fe80::1"}}, {Name: "vpn2", Outbound: "x"}}
	sc := IfaceRoutes(s)
	if sc == nil {
		t.Fatal("nil")
	}
	for _, w := range []string{
		"ip route replace default dev vpn1 table 210",
		"ip rule add from 192.168.1.50/32 lookup 210 pref 10000",
		"ip rule add from 192.168.1.64/28 lookup 210 pref 10000",
		"grep -qE '^10000:.*from 192\\.168\\.1\\.50(/32)? .*lookup 210([^0-9]|$)'",
	} {
		if !strings.Contains(sc.Up, w) {
			t.Fatalf("нет %q:\n%s", w, sc.Up)
		}
	}
	if strings.Contains(sc.Up, "evil") || strings.Contains(sc.Up, "fe80") || strings.Contains(sc.Up, "vpn2") {
		t.Fatalf("лишнее:\n%s", sc.Up)
	}
	if !strings.Contains(sc.Down, "while ip rule del pref 10000 from 192.168.1.50/32 2>/dev/null; do :; done") {
		t.Fatal(sc.Down)
	}
	if !strings.Contains(sc.Down, "ip route flush table 210") {
		t.Fatal(sc.Down)
	}
	// refresh возвращает маршрут и правила, если устройство пересоздали и они пропали
	for _, w := range []string{"ip route replace default dev vpn1 table 210", "ip rule add from 192.168.1.64/28 lookup 210 pref 10000", "if [ -d /sys/class/net/vpn1 ]"} {
		if !strings.Contains(sc.Refresh, w) {
			t.Fatalf("refresh: нет %q:\n%s", w, sc.Refresh)
		}
	}
	s.Ifaces = nil
	if IfaceRoutes(s) != nil {
		t.Fatal("без интерфейсов скрипт не нужен")
	}
}

func TestTProxyNeedsMarkAndTable(t *testing.T) {
	s := model.Default()
	s.Firewall.Mode, s.Firewall.Backend, s.Firewall.FwMark = "tproxy", "nft", 0
	if _, err := FromSettings(s, "nft"); err == nil {
		t.Fatal("fwmark 0 дал бы «ip rule add fwmark 0» — должна быть ошибка")
	}
}

func TestBlockIPv6(t *testing.T) {
	s := model.Default()
	if BlockIPv6(s) != nil {
		t.Error("по умолчанию блокировки IPv6 быть не должно")
	}
	s.Tun.BlockIPv6 = true
	if BlockIPv6(s) != nil {
		t.Error("без включённого TUN блокировка не нужна")
	}
	s.Tun.Enabled = true
	sc := BlockIPv6(s)
	if sc == nil {
		t.Fatal("блокировка не построена")
	}
	if !strings.Contains(sc.Up, "/proc/sys/net/ipv6") {
		t.Errorf("up должен пропускать системы без IPv6: %q", sc.Up)
	}
	if !strings.Contains(sc.Up, "ip -6 route replace unreachable ::/0 metric 1") {
		t.Errorf("up: %q", sc.Up)
	}
	if !strings.Contains(sc.Down, "ip -6 route del unreachable ::/0 metric 1") || !strings.Contains(sc.Down, "|| true") {
		t.Errorf("down должен снимать маршрут и не падать, если его нет: %q", sc.Down)
	}
}

func TestNodeIfaceRoutes(t *testing.T) {
	s := model.Default()
	s.Nodes = []model.Node{{Name: "a", Type: "vless"}, {Name: "sstp", Type: "iface", BindInterface: "sstp-vpn0"}, {Name: "off", Type: "iface", BindInterface: "x0", Disabled: true}, {Name: "l2tp", Type: "iface", BindInterface: "l2tp0"}}
	sc := NodeIfaceRoutes(s)
	if sc == nil {
		t.Fatal("nil")
	}
	for _, w := range []string{
		"while ip rule del pref 10200", "while ip -6 rule del pref 10200",
		"if [ -d /sys/class/net/sstp-vpn0 ]",
		"ip route replace default dev sstp-vpn0 table 300",
		"ip -6 route replace default dev sstp-vpn0 table 300",
		"ip rule add oif sstp-vpn0 lookup 300 pref 10200",
		"ip -6 rule add oif sstp-vpn0 lookup 300 pref 10200",
		"ip route replace default dev l2tp0 table 301",
		"ip rule add oif l2tp0 lookup 301 pref 10201",
	} {
		if !strings.Contains(sc.Up, w) {
			t.Fatalf("нет %q:\n%s", w, sc.Up)
		}
	}
	if strings.Contains(sc.Up, "x0") {
		t.Fatalf("отключённый узел попал в up:\n%s", sc.Up)
	}
	// refresh не пересоздаёт правило вслепую: сначала проверяет, что оно есть и смотрит на то же устройство,
	// иначе после переподключения интерфейса правило указывало бы на старый индекс
	for _, w := range []string{
		"if [ -d /sys/class/net/sstp-vpn0 ]",
		"grep -qE '^10200:.*oif sstp-vpn0 .*lookup 300([^0-9]|$)'",
		"ip rule add oif sstp-vpn0 lookup 300 pref 10200",
		"ip route replace default dev l2tp0 table 301",
		"ip -6 rule add oif l2tp0 lookup 301 pref 10201",
	} {
		if !strings.Contains(sc.Refresh, w) {
			t.Fatalf("refresh: нет %q:\n%s", w, sc.Refresh)
		}
	}
	if strings.Contains(sc.Refresh, "x0") {
		t.Fatalf("отключённый узел попал в refresh:\n%s", sc.Refresh)
	}
	for _, w := range []string{"while ip rule del pref 10200", "while ip -6 rule del pref 10200", "ip route flush table 300", "ip -6 route flush table 300"} {
		if !strings.Contains(sc.Down, w) {
			t.Fatalf("down: нет %q:\n%s", w, sc.Down)
		}
	}
	s.Nodes = s.Nodes[:1]
	if NodeIfaceRoutes(s) != nil {
		t.Fatal("без узлов-интерфейсов скрипт не нужен")
	}
}

// Диагностика должна перечислять только включённые узлы-интерфейсы и теми же таблицами и приоритетами,
// что и генератор правил: по ним панель отличает «правило пропало» от проблем туннеля.
func TestCheckNodeIfaceRoutes(t *testing.T) {
	s := model.Default()
	s.Nodes = []model.Node{{Name: "a", Type: "vless"}, {Name: "sstp", Type: "iface", BindInterface: "sstp-vpn0"}, {Name: "off", Type: "iface", BindInterface: "x0", Disabled: true}, {Name: "l2tp", Type: "iface", BindInterface: "l2tp0"}}
	c := CheckNodeIfaceRoutes(s)
	if len(c) != 2 {
		t.Fatalf("нужно два узла-интерфейса, получили %+v", c)
	}
	if c[0].Node != "sstp" || c[0].Iface != "sstp-vpn0" || c[0].Table != 300 || c[0].Pref != 10200 {
		t.Errorf("первый узел: %+v", c[0])
	}
	if c[1].Node != "l2tp" || c[1].Table != 301 || c[1].Pref != 10201 {
		t.Errorf("второй узел: %+v", c[1])
	}
}

// Повторное включение без снятия (например, после перезапуска панели) не должно плодить ip rule:
// перед добавлением правила маршрутизации включающий скрипт сначала убирает старое.
func TestTProxyUpIsIdempotent(t *testing.T) {
	for _, be := range []string{"nft", "iptables"} {
		sc, err := Generate(baseSpec("tproxy", be))
		if err != nil {
			t.Fatal(err)
		}
		del := strings.Index(sc.Up, "ip rule del fwmark 1 lookup 100")
		add := strings.Index(sc.Up, "ip rule add fwmark 1 lookup 100")
		if del < 0 || add < 0 || del > add {
			t.Errorf("%s: перед «ip rule add» должно быть «ip rule del» (del=%d add=%d)\n%s", be, del, add, sc.Up)
		}
		if !strings.Contains(sc.Down, "ip rule del fwmark 1 lookup 100") {
			t.Errorf("%s: снятие не убирает ip rule", be)
		}
	}
}

func TestExplain(t *testing.T) {
	out := "+ iptables -t mangle -N CP\n+ iptables -t mangle -A CP -p tcp -j TPROXY --on-port 1\niptables: No chain/target/match by that name."
	got := explain(out)
	for _, w := range []string{"No chain/target/match", "команда: iptables -t mangle -A CP", "модуля TPROXY"} {
		if !strings.Contains(got, w) {
			t.Fatalf("нет %q в %q", w, got)
		}
	}
	if strings.Contains(got, "mangle -N") {
		t.Fatalf("лишняя трассировка: %q", got)
	}
}

// Без модуля xt_addrtype (Keenetic) адреса роутера пропускаются списком, а скрипт не падает.
func TestIptablesWithoutAddrtype(t *testing.T) {
	dir := t.TempDir()
	log := dir + "/log"
	write := func(name, body string) {
		if err := os.WriteFile(dir+"/"+name, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("iptables", `echo "$*" >> `+log+"\ncase \"$*\" in *--help*|*\" -D \"*) exit 1;; esac\nexit 0\n")
	write("ip", "echo '2: br0    inet 192.168.1.1/24 brd 192.168.1.255 scope global br0'\necho '1: lo    inet 127.0.0.1/8 scope host lo'\n")
	sc, err := Generate(baseSpec("redirect", "iptables"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-e")
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	cmd.Stdin = strings.NewReader(sc.Up)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("скрипт упал: %v\n%s", err, out)
	}
	b, _ := os.ReadFile(log)
	got := string(b)
	if strings.Contains(got, "--dst-type") {
		t.Error("правило addrtype не должно применяться без модуля")
	}
	for _, want := range []string{"-d 127.0.0.0/8 -j RETURN", "-d 192.168.1.1 -j RETURN"} {
		if !strings.Contains(got, want) {
			t.Errorf("нет %q в:\n%s", want, got)
		}
	}
}

func TestRulesPresent(t *testing.T) {
	for _, be := range []string{"nft", "iptables"} {
		sc, err := Generate(baseSpec("redirect", be))
		if err != nil {
			t.Fatal(err)
		}
		if sc.Check == "" {
			t.Fatalf("%s: нет команды проверки", be)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/iptables", []byte("#!/bin/sh\n[ -f "+dir+"/present ] && echo '-A PREROUTING -j COREPANEL'\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	sc, _ := Generate(baseSpec("redirect", "iptables"))
	if sc.RulesPresent(context.Background()) {
		t.Error("правил нет, а проверка говорит, что есть")
	}
	if err := os.WriteFile(dir+"/present", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !sc.RulesPresent(context.Background()) {
		t.Error("правила есть, а проверка говорит, что нет")
	}
	if !(&Scripts{}).RulesPresent(context.Background()) {
		t.Error("без команды проверки считаем правила на месте")
	}
}

func TestTunForward(t *testing.T) {
	s := model.Default()
	if TunForward(s, "iptables") != nil {
		t.Error("TUN выключен — правил быть не должно")
	}
	s.Tun.Enabled = true
	if TunForward(s, "nft") != nil {
		t.Error("для nft правила не нужны")
	}
	sc := TunForward(s, "iptables")
	if sc == nil || !strings.Contains(sc.Up, "iptables -I FORWARD 1 -i tun0 -j ACCEPT") || !strings.Contains(sc.Check, "-C FORWARD -o tun0") {
		t.Fatalf("неверные правила: %+v", sc)
	}
	s.Tun.Name = "bad name; rm"
	if TunForward(s, "iptables") != nil {
		t.Error("недопустимое имя интерфейса принято")
	}
}
