package supervisor

import (
	"fmt"
	"net"
	"slices"
	"strings"

	"corepanel/internal/model"
)

// ifaceIPv4 — первый IPv4-адрес интерфейса или пустая строка (подменяется в тестах).
var ifaceIPv4 = func(name string) string {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	addrs, _ := i.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	return ""
}

// defaultLANIfaces — обычные имена LAN-моста: OpenWrt, Keenetic.
var defaultLANIfaces = []string{"br-lan", "br0"}

// interfaceNames — имена интерфейсов системы (подменяется в тестах).
var interfaceNames = func() []string {
	ifs, _ := net.Interfaces()
	names := make([]string, 0, len(ifs))
	for _, i := range ifs {
		names = append(names, i.Name)
	}
	return names
}

// PickDNSIfaces один раз подбирает интерфейсы DNS для настроек с адресом, вписанным вручную.
// Адрес интерфейса роутера заменяется выбором этого интерфейса, пропавший адрес — выбором LAN.
// 127.0.0.1 и 0.0.0.0 не трогаются: на них может ссылаться dnsmasq.
// changed — настройки изменены; done — повторять подбор не нужно (false, пока сеть не поднялась).
func PickDNSIfaces(set *model.Settings, lanIface string) (changed, done bool) {
	if len(set.DNS.ListenIfaces) > 0 {
		return false, true
	}
	host, port, err := net.SplitHostPort(set.DNS.Listen)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || ip.To4() == nil || ip.IsUnspecified() || ip.IsLoopback() {
		return false, true
	}
	for _, n := range interfaceNames() {
		if ifaceIPv4(n) == ip.String() {
			set.DNS.ListenIfaces = []string{n}
			return true, true
		}
	}
	if _, _, stale := staleDNSListen(set.DNS.Listen); !stale {
		return false, true // дополнительный адрес интерфейса: оставляем как есть
	}
	lan := set.Firewall.LANIfaces
	if len(lan) == 0 {
		lan = []string{lanIface}
	}
	var picked []string
	for _, n := range lan {
		if ifaceIPv4(n) != "" {
			picked = append(picked, n)
		}
	}
	if len(picked) == 0 {
		return false, false
	}
	set.DNS.ListenIfaces = picked
	set.DNS.Listen = net.JoinHostPort(ifaceIPv4(picked[0]), port)
	return true, true
}

// resolveDNSListen определяет, на каких адресах слушать DNS, и возвращает предупреждения.
// set — копия настроек: сохранённые значения не меняются.
func resolveDNSListen(set *model.Settings) (notes []string) {
	_, port, err := net.SplitHostPort(set.DNS.Listen)
	if err != nil {
		return nil
	}
	ifaces := set.DNS.ListenIfaces
	redirect := set.Firewall.DNSRedirect && (set.Firewall.Mode == "redirect" || set.Firewall.Mode == "tproxy")
	var stale string
	if len(ifaces) == 0 {
		host, _, isStale := staleDNSListen(set.DNS.Listen)
		if !isStale {
			return nil // адрес задан вручную и действует
		}
		stale = host
		ifaces = set.Firewall.LANIfaces
		if len(ifaces) == 0 {
			ifaces = defaultLANIfaces
		}
	} else if redirect {
		// перехваченный DNS приходит на адрес входящего интерфейса: там тоже нужен слушатель
		if len(set.Firewall.LANIfaces) == 0 {
			set.DNS.Listen = net.JoinHostPort("0.0.0.0", port)
			return []string{"перехват DNS включён для всех интерфейсов — DNS слушает на 0.0.0.0:" + port}
		}
		ifaces = slices.Clone(ifaces)
		for _, n := range set.Firewall.LANIfaces {
			if !slices.Contains(ifaces, n) {
				ifaces = append(ifaces, n)
			}
		}
	}

	var addrs, missing []string
	for _, n := range ifaces {
		ip := ifaceIPv4(n)
		if ip == "" {
			missing = append(missing, n)
			continue
		}
		if a := net.JoinHostPort(ip, port); !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		set.DNS.Listen = net.JoinHostPort("0.0.0.0", port)
		return []string{fmt.Sprintf("у интерфейсов DNS (%s) нет IPv4-адреса — слушаю на 0.0.0.0:%s", strings.Join(ifaces, ", "), port)}
	}
	set.DNS.Listen, set.DNS.ListenAddrs = addrs[0], addrs
	if stale != "" {
		notes = append(notes, fmt.Sprintf("адреса %s нет на роутере — DNS слушает на адресе локальной сети: %s", stale, strings.Join(addrs, ", ")))
	} else if len(missing) > 0 {
		notes = append(notes, fmt.Sprintf("DNS не слушает на интерфейсах без IPv4-адреса: %s", strings.Join(missing, ", ")))
	}
	return notes
}
