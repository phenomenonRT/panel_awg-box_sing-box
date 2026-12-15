package subs

import (
	"errors"
	"fmt"
	"strings"

	"corepanel/internal/importer"
	"corepanel/internal/model"
)

// Merged — итог подстановки подписки в настройки.
type Merged struct {
	Count  int      // сколько узлов теперь в подписке
	Errors []string // что провайдер отдал, но разобрать не удалось
}

// sourceName — имя узла в подписке (то, по чему узлы сопоставляются при обновлении).
func sourceName(n model.Node) string {
	name := strings.TrimSpace(n.Name)
	if name != "" {
		return name
	}
	switch {
	case n.Server != "":
		return fmt.Sprintf("%s:%d", n.Server, n.Port)
	case n.Type != "":
		return n.Type
	}
	return "Узел"
}

func uniqueName(name string, taken map[string]bool) string {
	if !taken[name] {
		return name
	}
	for i := 2; ; i++ {
		if c := fmt.Sprintf("%s %d", name, i); !taken[c] {
			return c
		}
	}
}

// Merge подставляет скачанную подписку sub-го номера в настройки: заменяет узлы подписки, сохраняя то, что
// пользователь менял у прежних узлов (выключен, цепочка, интерфейс), и обновляет группу подписки. Повторяет
// mergeSubscription из интерфейса. Меняет set; при ошибке нужно отбросить копию.
func Merge(set *model.Settings, idx int, res importer.Result) (Merged, error) {
	if idx < 0 || idx >= len(set.Subscriptions) {
		return Merged{}, errors.New("подписки нет в настройках")
	}
	sub := &set.Subscriptions[idx]
	if len(res.Nodes) == 0 {
		return Merged{}, errors.New("подписка не содержит распознанных узлов")
	}
	incoming := Apply(res.Nodes, sub.Filter, set.Core)
	if len(incoming) == 0 {
		return Merged{}, errors.New("под фильтр подписки не подходит ни один узел")
	}

	refs := sub.Nodes
	tracked := map[string]bool{}
	for _, r := range refs {
		tracked[r.NodeName] = true
	}
	oldByName := map[string]model.Node{}
	var oldNodes, otherNodes []model.Node
	for _, n := range set.Nodes {
		if tracked[n.Name] {
			oldNodes = append(oldNodes, n)
			oldByName[n.Name] = n
		} else {
			otherNodes = append(otherNodes, n)
		}
	}
	taken := map[string]bool{}
	for _, n := range otherNodes {
		taken[n.Name] = true
	}
	for _, g := range set.Groups {
		taken[g.Name] = true
	}
	bySource := map[string][]model.SubscriptionNode{}
	for _, r := range refs {
		bySource[r.SourceName] = append(bySource[r.SourceName], r)
	}

	var updated []model.Node
	var updatedRefs []model.SubscriptionNode
	matched := map[string]bool{}
	for _, n := range incoming {
		src := sourceName(n)
		var prev *model.SubscriptionNode
		if c := bySource[src]; len(c) > 0 {
			prev = &c[0]
			bySource[src] = c[1:]
		}
		name := ""
		if prev != nil && !taken[prev.NodeName] {
			name = prev.NodeName
		} else {
			name = uniqueName(model.SafeName(src), taken)
		}
		if old, ok := oldByName[name]; ok && !old.Offline { // у заглушки пользовательских правок нет
			matched[name] = true
			n.Disabled = old.Disabled
			if old.Detour != "" {
				n.Detour = old.Detour
			}
			if old.BindInterface != "" {
				n.BindInterface = old.BindInterface
			}
			if old.System && (n.Type == "wireguard" || n.Type == "awg") {
				n.System = true
			}
		}
		n.Name = name
		n.Offline = false
		taken[name] = true
		updated = append(updated, n)
		updatedRefs = append(updatedRefs, model.SubscriptionNode{SourceName: src, NodeName: name})
	}

	// При частично разобранной подписке сохраняем узлы, которые могли не попасть в ответ из-за ошибки.
	sourceOf := map[string]string{}
	for _, r := range refs {
		sourceOf[r.NodeName] = r.SourceName
	}
	var retained []model.Node
	retainedNames := map[string]bool{}
	if len(res.Errors) > 0 {
		for _, n := range oldNodes {
			if matched[n.Name] || n.Offline {
				continue
			}
			key := sourceOf[n.Name]
			if key == "" {
				key = n.Name
			}
			inErr := false
			for _, e := range res.Errors {
				inErr = inErr || strings.Contains(e, key)
			}
			if inErr && len(Apply([]model.Node{n}, sub.Filter, set.Core)) > 0 {
				retained = append(retained, n)
				retainedNames[n.Name] = true
			}
		}
	}
	newRefs := []model.SubscriptionNode{}
	if len(res.Errors) > 0 {
		for _, r := range refs {
			if retainedNames[r.NodeName] {
				newRefs = append(newRefs, r)
			}
		}
	}
	sub.Nodes = append(newRefs, updatedRefs...)
	set.Nodes = append(append(otherNodes, retained...), updated...)

	// группа подписки: убрать прежние имена, добавить действующие
	if sub.Group != "" {
		old := tracked
		live := map[string]bool{}
		for _, n := range set.Nodes {
			if !n.Disabled {
				live[n.Name] = true
			}
		}
		for gi := range set.Groups {
			g := &set.Groups[gi]
			if g.Name != sub.Group {
				continue
			}
			members := make([]string, 0, len(g.Members)+len(sub.Nodes))
			for _, m := range g.Members {
				if !old[m] {
					members = append(members, m)
				}
			}
			for _, r := range sub.Nodes {
				if live[r.NodeName] {
					members = append(members, r.NodeName)
				}
			}
			g.Members = members
			if g.Default != "" {
				found := false
				for _, m := range g.Members {
					found = found || m == g.Default
				}
				if !found {
					g.Default = ""
					if len(g.Members) > 0 {
						g.Default = g.Members[0]
					}
				}
			}
		}
	}
	return Merged{Count: len(updated), Errors: res.Errors}, nil
}
