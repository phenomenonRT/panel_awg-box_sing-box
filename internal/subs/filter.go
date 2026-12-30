package subs

import (
	"regexp"
	"strconv"
	"strings"

	"corepanel/internal/model"
)

// Отбор узлов по фильтру подписки. Повторяет importfilter.js: фильтр, сохранённый в настройках, одинаково действует
// и в интерфейсе, и при обновлении подписки на самом роутере.

func coreSupports(n model.Node, core string) bool {
	if core == model.CoreAmnezia {
		return true
	}
	switch n.Type {
	case "awg", "mieru", "snell":
		return false
	}
	return n.Network != "xhttp"
}

func netOf(n model.Node) string {
	switch n.Type {
	case "vless", "vmess", "trojan":
		if n.Network == "" {
			return "tcp"
		}
		return n.Network
	}
	return ""
}

var portRange = regexp.MustCompile(`^(\d+)(?:-(\d+))?$`)

// parsePorts: «443, 8000-9000» → [[443 443] [8000 9000]]; нераспознанные куски пропускаются.
func parsePorts(text string) [][2]int {
	var out [][2]int
	for _, p := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		m := portRange.FindStringSubmatch(p)
		if m == nil {
			continue
		}
		a, _ := strconv.Atoi(m[1])
		b := a
		if m[2] != "" {
			b, _ = strconv.Atoi(m[2])
		}
		out = append(out, [2]int{a, b})
	}
	return out
}

func wordsOf(text string) []string {
	var out []string
	for _, w := range strings.Split(strings.ToLower(text), ",") {
		if w = strings.TrimSpace(w); w != "" {
			out = append(out, w)
		}
	}
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Matches — подходит ли узел под фильтр (nil — подходит любой).
func Matches(n model.Node, f *model.ImportFilter) bool {
	if f == nil {
		return true
	}
	if len(f.Types) > 0 && !contains(f.Types, n.Type) {
		return false
	}
	if nt := netOf(n); len(f.Networks) > 0 && nt != "" && !contains(f.Networks, nt) {
		return false
	}
	if sec := securityOf(n); len(f.Security) > 0 && sec != "" && !contains(f.Security, sec) {
		return false
	}
	if want := parsePorts(f.Ports); len(want) > 0 {
		var have [][2]int
		if n.Port > 0 {
			have = append(have, [2]int{n.Port, n.Port})
		}
		for _, sp := range n.ServerPorts {
			have = append(have, parsePorts(sp)...)
		}
		hit := false
		for _, h := range have {
			for _, w := range want {
				if h[0] <= w[1] && w[0] <= h[1] {
					hit = true
				}
			}
		}
		if !hit {
			return false
		}
	}
	name := strings.ToLower(n.Name)
	for _, w := range wordsOf(f.Exclude) {
		if strings.Contains(name, w) {
			return false
		}
	}
	words := wordsOf(f.Name)
	if len(words) == 0 {
		return true
	}
	for _, w := range words {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

// securityOf — что внутри протокола; «» — выбирать не из чего. То же, что securityOf в importfilter.js.
func securityOf(n model.Node) string {
	switch n.Type {
	case "vless", "vmess", "trojan":
		v := "none"
		if n.Reality {
			v = "reality"
		} else if n.TLS {
			v = "tls"
		}
		if strings.Contains(n.Flow, "vision") {
			v += "-vision"
		}
		return v
	case "shadowsocks":
		if n.Method != "" {
			return "ss:" + strings.ToLower(n.Method)
		}
	}
	return ""
}

// Apply оставляет узлы, которые умеет выбранное ядро и которые подходят под фильтр.
func Apply(nodes []model.Node, f *model.ImportFilter, core string) []model.Node {
	out := make([]model.Node, 0, len(nodes))
	for _, n := range nodes {
		if coreSupports(n, core) && Matches(n, f) {
			out = append(out, n)
		}
	}
	return out
}
