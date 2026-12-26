package gen

import (
	"fmt"

	"corepanel/internal/model"
)

// Проверочные входы нужны, чтобы скачать файл ровно через один выбранный узел: у ядра нет другого
// способа отправить запрос «через этот узел», кроме отдельного входа с правилом маршрутизации.
// Входы слушают только 127.0.0.1, создаются лишь при включённой проверке передачи данных и
// нумеруются так же, как model.Settings.ProbePort.

type probeItem struct {
	node string
	port int
	tag  string
}

func probeTag(i int) string { return fmt.Sprintf("probe-in-%d", i+1) }

// probeList — проверочные входы: по одному на узел из model.Settings.ProbeTargets. Узлы, для которых
// ядру нечего отдать (тип не поддерживается), пропускаются, но номера портов остальных не сдвигаются.
func probeList(s *model.Settings, p *plan) []probeItem {
	var out []probeItem
	for i, name := range s.ProbeTargets() {
		if p != nil && p.skipped[name] {
			continue
		}
		out = append(out, probeItem{node: name, port: s.Monitor.PortBase() + i, tag: probeTag(i)})
	}
	if port := s.ProbePort("direct"); port != 0 {
		out = append(out, probeItem{node: "direct", port: port, tag: probeTag(model.MaxProbeTargets)})
	}
	return out
}
