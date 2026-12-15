package model

import "fmt"

// refSlot — место в настройках, где узел или группа указаны по имени (кроме участников групп).
type refSlot struct {
	p        *string
	what     string // где это, для сообщения
	fallback string // чем заменить, если цель пропала
}

func (s *Settings) refSlots() []refSlot {
	var out []refSlot
	for i := range s.Rules {
		out = append(out, refSlot{&s.Rules[i].Outbound, fmt.Sprintf("правило №%d", i+1), "direct"})
	}
	for i := range s.Ifaces {
		out = append(out, refSlot{&s.Ifaces[i].Outbound, "интерфейс «" + s.Ifaces[i].Name + "»", "direct"})
	}
	for i := range s.Proxies {
		out = append(out, refSlot{&s.Proxies[i].Outbound, "прокси «" + s.Proxies[i].Name + "»", ""})
	}
	for i := range s.Nodes {
		out = append(out, refSlot{&s.Nodes[i].Detour, "цепочка узла «" + s.Nodes[i].Name + "»", ""})
	}
	out = append(out,
		refSlot{&s.Final, "исходящий по умолчанию", "direct"},
		refSlot{&s.General.UpdateVia, "загрузка наборов правил", ""},
		refSlot{&s.DNS.RemoteDetour, "DNS remote", ""},
	)
	return out
}

// PruneRefs убирает ссылки на несуществующие узлы и группы (после замены узлов подписки): битые ссылки становятся
// direct или пустыми, группы теряют лишних участников. Возвращает описание правок. Повторяет «Убрать лишнее» из
// интерфейса, но работает на сервере — когда подписка обновилась сама, при запуске, и страницы никто не открывал.
func (s *Settings) PruneRefs() []string {
	var out []string
	have := map[string]bool{"direct": true, "block": true}
	for _, n := range s.Nodes {
		have[n.Name] = true
	}
	for _, g := range s.Groups {
		have[g.Name] = true
	}
	for i := range s.Groups {
		g := &s.Groups[i]
		keep := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			if have[m] {
				keep = append(keep, m)
			}
		}
		if len(keep) != len(g.Members) {
			out = append(out, "группа «"+g.Name+"»: убраны исчезнувшие участники")
			g.Members = keep
		}
		if g.Default != "" {
			found := false
			for _, m := range g.Members {
				found = found || m == g.Default
			}
			if !found {
				first := ""
				if len(g.Members) > 0 {
					first = g.Members[0]
				}
				out = append(out, "группа «"+g.Name+"»: узел по умолчанию заменён")
				g.Default = first
			}
		}
	}
	for _, sl := range s.refSlots() {
		if *sl.p != "" && !have[*sl.p] {
			out = append(out, sl.what+": «"+*sl.p+"» больше нет")
			*sl.p = sl.fallback
		}
	}
	for i := range s.Subscriptions {
		refs := make([]SubscriptionNode, 0, len(s.Subscriptions[i].Nodes))
		for _, r := range s.Subscriptions[i].Nodes {
			if have[r.NodeName] {
				refs = append(refs, r)
			}
		}
		s.Subscriptions[i].Nodes = refs
	}
	return out
}

// WithoutOfflineRefs возвращает копию, в которой правила, интерфейсы, прокси, цепочки и т. п. не ссылаются на узлы-заглушки
// (подписка в ОЗУ ещё не скачана): такие ссылки превращаются в direct. Участников групп это не трогает: пустую группу
// генератор сам заменяет на direct и предупреждает. Если заглушек нет, возвращает s.
func (s *Settings) WithoutOfflineRefs() *Settings {
	off := map[string]bool{}
	for _, n := range s.Nodes {
		if n.Offline {
			off[n.Name] = true
		}
	}
	if len(off) == 0 {
		return s
	}
	// поверхностная копия: меняем только срезы, которые перезаписываем (поля вроде ListenAddrs или CorePort остаются)
	cp := *s
	c := &cp
	c.Rules = append([]Rule(nil), s.Rules...)
	c.Ifaces = append([]Iface(nil), s.Ifaces...)
	c.Proxies = append([]ProxyServer(nil), s.Proxies...)
	c.Nodes = append([]Node(nil), s.Nodes...)
	for _, sl := range c.refSlots() {
		if off[*sl.p] {
			*sl.p = sl.fallback
		}
	}
	return c
}
