package model

import (
	"encoding/json"
	"strings"
)

// Подписки в ОЗУ. Узлы такой подписки (Subscription.RAM) живут только в памяти: на флеш-память попадает «урезанная»
// копия настроек (Persistable), а после перезапуска вместо узлов стоят заглушки (AddPlaceholders), чтобы группы и
// правила, которые ссылаются на узлы по имени, остались целыми, пока подписка скачивается.

// RAMSubscription — подписка с узлами только в ОЗУ.
func (s *Settings) RAMSubscription(i int) bool {
	return i >= 0 && i < len(s.Subscriptions) && s.Subscriptions[i].RAM
}

// HasRAM сообщает, есть ли хотя бы одна подписка в ОЗУ.
func (s *Settings) HasRAM() bool {
	for _, sub := range s.Subscriptions {
		if sub.RAM {
			return true
		}
	}
	return false
}

// SubIndex возвращает номер подписки с таким адресом или -1.
func (s *Settings) SubIndex(url string) int {
	for i, sub := range s.Subscriptions {
		if sub.URL == url {
			return i
		}
	}
	return -1
}

// RAMNames возвращает имена узлов, которые принадлежат подпискам в ОЗУ.
func (s *Settings) RAMNames() map[string]bool {
	out := map[string]bool{}
	for _, sub := range s.Subscriptions {
		if !sub.RAM {
			continue
		}
		for _, r := range sub.Nodes {
			out[r.NodeName] = true
		}
	}
	return out
}

// Persistable возвращает копию настроек для записи на флеш-память: без самих узлов подписок в ОЗУ. Имена узлов
// остаются в связях подписки (SourceName→NodeName), в группах и правилах, поэтому после перезапуска ссылки не рвутся.
// extraURLs — подписки, которые тоже нужно считать «в ОЗУ» (используется при чистке копии .bak: она сделана
// до того, как подписку перевели в ОЗУ).
func (s *Settings) Persistable(extraURLs ...string) *Settings {
	return s.persistable(extraURLs, true)
}

func (s *Settings) persistable(extraURLs []string, deep bool) *Settings {
	c := s
	if deep {
		b, _ := json.Marshal(s)
		c = &Settings{}
		_ = json.Unmarshal(b, c)
	}
	ram := map[string]bool{}
	for _, u := range extraURLs {
		ram[u] = true
	}
	for _, sub := range c.Subscriptions {
		if sub.RAM {
			ram[sub.URL] = true
		}
	}
	if len(ram) == 0 {
		// заглушки (Offline) на флеш-память не попадают никогда
		c.Nodes = dropNodes(c.Nodes, func(n Node) bool { return n.Offline })
		return c
	}
	drop := map[string]bool{}
	for _, sub := range c.Subscriptions {
		if !ram[sub.URL] {
			continue
		}
		for _, r := range sub.Nodes {
			drop[r.NodeName] = true
		}
	}
	c.Nodes = dropNodes(c.Nodes, func(n Node) bool { return n.Offline || drop[n.Name] })
	return c
}

func dropNodes(nodes []Node, drop func(Node) bool) []Node {
	out := make([]Node, 0, len(nodes))
	for _, n := range nodes {
		if !drop(n) {
			out = append(out, n)
		}
	}
	return out
}

// AddPlaceholders добавляет выключенные заглушки для узлов подписок в ОЗУ, которых нет в списке. Нужно после чтения
// настроек с диска: узлов там нет, а имена в группах и правилах есть.
func (s *Settings) AddPlaceholders() {
	have := map[string]bool{}
	for _, n := range s.Nodes {
		have[n.Name] = true
	}
	for _, sub := range s.Subscriptions {
		if !sub.RAM {
			continue
		}
		for _, r := range sub.Nodes {
			if r.NodeName == "" || have[r.NodeName] {
				continue
			}
			have[r.NodeName] = true
			s.Nodes = append(s.Nodes, Node{Name: r.NodeName, Disabled: true, Offline: true})
		}
	}
}

// DropStalePlaceholders убирает заглушки, которым не к чему относиться: подписку вернули в обычный режим или удалили,
// а узлы так и не были загружены. Вместе с заглушкой убираются её записи в связях подписок и в группах, иначе
// выключенные пустые узлы остались бы в списке насовсем.
func (s *Settings) DropStalePlaceholders() {
	ram := s.RAMNames()
	gone := map[string]bool{}
	for _, n := range s.Nodes {
		if n.Offline && !ram[n.Name] {
			gone[n.Name] = true
		}
	}
	if len(gone) == 0 {
		return
	}
	s.Nodes = dropNodes(s.Nodes, func(n Node) bool { return gone[n.Name] && n.Offline })
	for i := range s.Subscriptions {
		refs := make([]SubscriptionNode, 0, len(s.Subscriptions[i].Nodes))
		for _, r := range s.Subscriptions[i].Nodes {
			if !gone[r.NodeName] {
				refs = append(refs, r)
			}
		}
		s.Subscriptions[i].Nodes = refs
	}
	for i := range s.Groups {
		mem := make([]string, 0, len(s.Groups[i].Members))
		for _, m := range s.Groups[i].Members {
			if !gone[m] {
				mem = append(mem, m)
			}
		}
		s.Groups[i].Members = mem
	}
}

// ReplaceRAMNodes подставляет в s узлы подписок в ОЗУ из cur — сервер хранит их в памяти и считает главными: настройки,
// присланные страницей, могли быть получены до того, как подписка скачалась, и затёрли бы свежие узлы заглушками.
// Узлы подписки, которую только что перевели в ОЗУ (в cur она была обычной), остаются как есть.
func (s *Settings) ReplaceRAMNodes(cur *Settings) {
	if cur == nil {
		return
	}
	for i := range s.Subscriptions {
		sub := &s.Subscriptions[i]
		j := cur.SubIndex(sub.URL)
		if !sub.RAM {
			// подписку вернули в обычный режим: загруженные узлы остаются обычными, а заглушки убираются
			continue
		}
		if j < 0 || !cur.Subscriptions[j].RAM {
			continue // только что включили ОЗУ: настоящие узлы пришли со страницы
		}
		curSub := cur.Subscriptions[j]
		oldNames := map[string]bool{}
		for _, r := range sub.Nodes {
			oldNames[r.NodeName] = true
		}
		newNames := map[string]bool{}
		for _, r := range curSub.Nodes {
			oldNames[r.NodeName] = true
			newNames[r.NodeName] = true
		}
		curNodes := map[string]Node{}
		for _, n := range cur.Nodes {
			curNodes[n.Name] = n
		}
		s.Nodes = dropNodes(s.Nodes, func(n Node) bool { return oldNames[n.Name] })
		for _, r := range curSub.Nodes {
			if n, ok := curNodes[r.NodeName]; ok {
				s.Nodes = append(s.Nodes, n)
			}
		}
		sub.Nodes = append([]SubscriptionNode(nil), curSub.Nodes...)
		if sub.Group != "" {
			for g := range s.Groups {
				if s.Groups[g].Name != sub.Group {
					continue
				}
				mem := make([]string, 0, len(s.Groups[g].Members))
				for _, m := range s.Groups[g].Members {
					if !oldNames[m] || newNames[m] {
						mem = append(mem, m)
					}
				}
				seen := map[string]bool{}
				for _, m := range mem {
					seen[m] = true
				}
				for _, r := range curSub.Nodes {
					if !seen[r.NodeName] {
						mem = append(mem, r.NodeName)
					}
				}
				s.Groups[g].Members = mem
			}
		}
	}
	// подписка пропала из списка или вернулась в обычный режим — заглушки больше не нужны
	s.DropStalePlaceholders()
}

// SafeName приводит имя узла из подписки к допустимому: без запятых, кавычек и переводов строк и не совпадающее с
// зарезервированными именами. Интерфейс подсказывает об этом при сохранении, но при обновлении подписки на роутере,
// когда страницу никто не смотрит, плохое имя не должно остановить запуск ядра.
func SafeName(name string) string {
	name = strings.TrimSpace(badNameChars.ReplaceAllString(name, " "))
	if name == "" {
		name = "Узел"
	}
	if reserved[name] {
		name += " (узел)"
	}
	return name
}
