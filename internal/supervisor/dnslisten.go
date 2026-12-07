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
