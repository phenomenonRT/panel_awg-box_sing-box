package supervisor

// Дополнительные функции наблюдения; каждая включается своей галочкой и по умолчанию выключена.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"corepanel/internal/model"
)

const (
	directCacheFor = time.Minute     // одного прямого замера хватает на несколько узлов подряд
	protoHintEvery = 6 * time.Hour   // не чаще про один протокол
	notifyEvery    = time.Hour       // не чаще про одну группу
	notifyRetry    = 5 * time.Minute // повтор, если сообщение не ушло
)

// telegramAPI — адрес Bot API (в тестах подменяется).
var telegramAPI = "https://api.telegram.org"

type extra struct {
	mu       sync.Mutex
	directMu sync.Mutex // отдельный: прямой замер долгий
	directAt time.Time
	directOK bool
	noted    time.Time
	proto    map[string]time.Time
	notified map[string]time.Time
}

// nodeToBlame скачивает файл напрямую: если и так плохо, дело в самом канале или в адресе проверки, а не в узле.
func (s *Supervisor) nodeToBlame(set *model.Settings, node string) bool {
	m := set.Monitor
	if !m.DirectCheck || !m.DataCheck || node == "direct" {
		return true
	}
	s.extra.directMu.Lock()
	defer s.extra.directMu.Unlock()
	if time.Since(s.extra.directAt) >= directCacheFor {
		c := *set
		if m.DirectURL != "" {
			c.Monitor.ProbeURL = m.DirectURL
		}
		r := dataProbe(context.Background(), &c, "direct")
		s.extra.directAt, s.extra.directOK = time.Now(), r.Skipped || r.OK // проверить нечем — судим как раньше
	}
	if !s.extra.directOK && time.Since(s.extra.noted) >= time.Hour {
		s.extra.noted = time.Now()
		s.Logs.Add(fmt.Sprintf("[panel] узел %s не отмечен: напрямую файл тоже не скачался — похоже, дело в канале или в адресе проверки", node))
	}
	return s.extra.directOK
}

// killConns разрывает соединения, идущие через брошенный узел этой группы: приложения переподключатся
// уже через новый, а не будут ждать на зависшем.
func (s *Supervisor) killConns(ctx context.Context, set *model.Settings, group, node string) {
	var resp struct {
		Connections []clashConn `json:"connections"`
	}
	if err := clashGetJSON(ctx, set, "/connections", maxConnsBody, &resp); err != nil {
		return
	}
	n := 0
	for _, c := range resp.Connections {
		if slices.Contains(c.Chains, group) && slices.Contains(c.Chains, node) && clashDelete(ctx, set, "/connections/"+c.ID) == nil {
			n++
		}
	}
	if n > 0 {
		s.Logs.Add(fmt.Sprintf("[panel] группа %s: разорвано соединений через %s: %d", group, node, n))
	}
}

// badHourDue: узел в этот час обычно подводит — в начале часа проверяем его вне очереди.
func (s *Supervisor) badHourDue(set *model.Settings, st *failoverState, node string) bool {
	hour := time.Now().Unix() / 3600
	if !set.Monitor.HourMemory || !set.Monitor.DataCheck || set.ProbePort(node) == 0 || st.hourSeen == hour ||
		!slices.Contains(s.Stats.BadThisHour(), node) {
		return false
	}
	st.hourSeen = hour
	return true
}

// protoHint пишет в колокольчик, когда плохи все узлы одного протокола, а другой работает.
func (s *Supervisor) protoHint(set *model.Settings, targets []string) {
	if !set.Monitor.ProtoHint {
		return
	}
	types := map[string]string{}
	for _, n := range set.Nodes {
		types[n.Name] = n.Type
	}
	suspects := s.Stats.Suspects()
	total, bad := map[string]int{}, map[string]int{}
	for _, name := range targets {
		t := types[name]
		if t == "" {
			continue
		}
		total[t]++
		if slices.Contains(suspects, name) {
			bad[t]++
		}
	}
	var good []string
	for t := range total {
		if bad[t] < total[t] {
			good = append(good, t)
		}
	}
	if len(good) == 0 { // плохо всё — это не про протокол
		return
	}
	sort.Strings(good)
	s.extra.mu.Lock()
	defer s.extra.mu.Unlock()
	for t, n := range total {
		if n < 2 || bad[t] < n || time.Since(s.extra.proto[t]) < protoHintEvery {
			continue
		}
		if s.extra.proto == nil {
			s.extra.proto = map[string]time.Time{}
		}
		s.extra.proto[t] = time.Now()
		s.Logs.Add(fmt.Sprintf("[panel] не работают все узлы протокола %s (%d), а %s работает — возможно, провайдер режет именно этот протокол", t, n, strings.Join(good, ", ")))
	}
}

// notifyDown пишет в Telegram, что в группе не осталось рабочих узлов.
func (s *Supervisor) notifyDown(set *model.Settings, group string) {
	m := set.Monitor
	if !m.Telegram || m.TGToken == "" || m.TGChat == "" {
		return
	}
	s.extra.mu.Lock()
	defer s.extra.mu.Unlock()
	if time.Since(s.extra.notified[group]) < notifyEvery {
		return
	}
	if s.extra.notified == nil {
		s.extra.notified = map[string]time.Time{}
	}
	s.extra.notified[group] = time.Now()
	// сначала через узлы, к которым нет претензий (api.telegram.org напрямую часто недоступен), потом напрямую
	var proxies []string
	bad := s.Stats.Suspects()
	for _, name := range set.ProbeTargets() {
		if !slices.Contains(bad, name) && len(proxies) < 3 {
			proxies = append(proxies, "http://"+probeAddr(set.ProbePort(name)))
		}
	}
	text := "corepanel: в группе «" + group + "» не осталось рабочих узлов"
	go func() {
		if !sendTelegram(m.TGToken, m.TGChat, text, append(proxies, "")) {
			// не ушло (нет связи или Telegram недоступен) — не ждать час, повторить раньше
			s.extra.mu.Lock()
			s.extra.notified[group] = time.Now().Add(notifyRetry - notifyEvery)
			s.extra.mu.Unlock()
			s.Logs.Add("[panel] не удалось отправить уведомление в Telegram — проверьте токен, ID чата и доступ к api.telegram.org")
		}
	}()
}

// sendTelegram пробует пути по очереди («» — напрямую). Ошибки наружу не отдаются: в их тексте был бы токен.
func sendTelegram(token, chat, text string, proxies []string) bool {
	for _, p := range proxies {
		tr := &http.Transport{DisableKeepAlives: true}
		if p != "" {
			u, err := url.Parse(p)
			if err != nil {
				continue
			}
			tr.Proxy = http.ProxyURL(u)
		}
		resp, err := (&http.Client{Transport: tr, Timeout: 15 * time.Second}).PostForm(telegramAPI+"/bot"+token+"/sendMessage",
			url.Values{"chat_id": {chat}, "text": {text}})
		if err != nil {
			continue
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return true
		}
	}
	return false
}
