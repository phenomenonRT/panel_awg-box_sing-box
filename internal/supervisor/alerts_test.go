package supervisor

import (
	"fmt"
	"strings"
	"testing"
)

func TestAlertsPickErrorsAndKeepLast15(t *testing.T) {
	a := &Alerts{}
	for _, line := range []string{
		"[panel] запущен amnezia-box (pid 1), конфиг /x",
		"[panel] нет маршрута в интернет — это не сбой: запуск будет повторяться каждые 10 с",
		"[panel] IPv6 заблокирован на время работы ядра",
		"+0300 2026-12-07 15:00:00 INFO [1 0ms] outbound/vless[a]: connection to ERROR.example:443",
		"+0300 2026-12-07 15:00:00 WARN something",
	} {
		a.Add(line)
	}
	if got := a.List(); len(got) != 0 {
		t.Fatalf("не ошибки попали в список: %+v", got)
	}

	a.Add("+0300 2026-12-07 15:00:00 ERROR [123 5.0s] connection: open connection to a.com:443 using outbound/vless[n]: i/o timeout")
	a.Add("[panel] брандмауэр: exit status 1")
	a.Add("+0300 2026-12-07 15:00:09 ERROR [456 5.1s] connection: open connection to b.org:80 using outbound/vless[n]: i/o timeout")
	got := a.List()
	if len(got) != 2 || got[0].Source != "core" || got[0].Count != 2 || !strings.HasPrefix(got[0].Text, "connection: ") || !strings.Contains(got[0].Text, "b.org") {
		t.Fatalf("повтор должен объединиться и встать первым: %+v", got)
	}
	if got[0].First >= got[1].First {
		t.Fatalf("повтор должен помнить номер первого появления: %+v", got)
	}
	if got[0].ID <= got[1].ID {
		t.Fatalf("новое появление должно получить больший номер: %+v", got)
	}

	a.Add("FATAL[0000] start service: boom")
	for i := range 30 {
		a.Add(fmt.Sprintf("[panel] набор «%c»: не удалось скачать", 'a'+i))
	}
	if got = a.List(); len(got) != alertsMax || !strings.Contains(got[0].Text, fmt.Sprintf("«%c»", 'a'+29)) {
		t.Fatalf("должно остаться %d последних: %d, %+v", alertsMax, len(got), got[0])
	}
	a.Clear()
	if len(a.List()) != 0 {
		t.Fatal("список не очищен")
	}
}
