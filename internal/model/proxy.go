package model

import (
	"net"
	"strconv"
)

// validateProxies проверяет включённые дополнительные прокси: порты не должны пересекаться между собой
// и с другими портами ядра.
func (s *Settings) validateProxies(add func(level, f string, a ...any)) {
	used := map[int]string{}
	for what, p := range map[string]int{"mixed": s.Inbounds.MixedPort, "redirect": s.Inbounds.RedirPort, "tproxy": s.Inbounds.TProxyPort} {
		if p > 0 {
			used[p] = what
		}
	}
	for what, addr := range map[string]string{"Clash API": s.General.Controller, "DNS": s.DNS.Listen} {
		if _, ps, err := net.SplitHostPort(addr); err == nil {
			if p, err := strconv.Atoi(ps); err == nil && (what != "DNS" || s.DNS.Enabled) {
				used[p] = what
			}
		}
	}
	for _, p := range s.Proxies {
		if p.Disabled {
			continue
		}
		if p.Type != "mixed" && p.Type != "socks" && p.Type != "http" {
			add("error", "прокси «%s»: неизвестный тип «%s»", p.Name, p.Type)
		}
		if p.Port < 1 || p.Port > 65535 {
			add("error", "прокси «%s»: укажите порт от 1 до 65535", p.Name)
		} else if other := used[p.Port]; other != "" {
			add("error", "прокси «%s»: порт %d уже занят (%s)", p.Name, p.Port, other)
		} else {
			used[p.Port] = p.Name
		}
		if (p.Username == "") != (p.Password == "") {
			add("error", "прокси «%s»: логин и пароль заполняются вместе", p.Name)
		}
		if p.LAN && p.Username == "" && p.Password == "" {
			add("warn", "прокси «%s» доступен из сети без пароля", p.Name)
		}
	}
}
