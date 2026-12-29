package supervisor

// Диагноз неисправного узла: адрес не отвечает, соединение замораживают, режут скорость и т. п. От этого
// зависит, что делать: при блокировке адреса смена протокола не поможет, при заморозке — другой IP не нужен.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"time"

	"corepanel/internal/model"
)

// Виды диагноза; подписи и советы для них — в интерфейсе статистики.
const (
	diagAddress = "address" // порт сервера не открывается
	diagProxy   = "proxy"   // порт открыт, а прокси не отвечает
	diagFrozen  = "frozen"  // пинг есть, передача замирает
	diagSlow    = "slow"    // данные идут медленнее порога
	diagUDP     = "udp"     // UDP-узел не отвечает: причину не различить
	diagDNS     = "dns"     // имя сервера не определяется
)

var diagText = map[string]string{
	diagAddress: "адрес сервера не отвечает (блокировка адреса или сервер выключен)",
	diagProxy:   "порт открыт, но прокси не отвечает (режут протокол или неверны настройки)",
	diagFrozen:  "соединение замораживают",
	diagSlow:    "режут скорость",
	diagUDP:     "UDP-узел не отвечает (режут UDP или сервер выключен)",
	diagDNS:     "имя сервера не определяется",
}

const (
	diagEvery   = 30 * time.Minute // не чаще про один узел
	diagPerTick = 2                // узлов за один заход, чтобы не слать пачки соединений
)

var (
	// diagWait — сколько ждать, не закроет ли ядро соединение с сервером узла.
	diagWait   = 9 * time.Second
	lookupHost = func(ctx context.Context, host string) ([]string, error) {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return net.DefaultResolver.LookupHost(ctx, host)
	}
)

func (s *Supervisor) watchDiagnose(done <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
		}
	}()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		s.diagnoseRound(ctx, s.getSet())
	}
}

func (s *Supervisor) diagnoseRound(ctx context.Context, set *model.Settings) {
	if set == nil || !set.Monitor.Diagnose || !set.Monitor.DataCheck {
		return
	}
	left, direct := diagPerTick, false
	for _, name := range s.Stats.NeedDiag(diagEvery) {
		i := slices.IndexFunc(set.Nodes, func(n model.Node) bool { return n.Name == name })
		if i < 0 || set.Nodes[i].Disabled || set.Nodes[i].Server == "" {
			continue
		}
		if left == 0 {
			return
		}
		left--
		// сначала без прокси: если плох сам интернет, узел ни при чём
		if !direct {
			if !directWorks(ctx, set) {
				return
			}
			direct = true
		}
		kind, known := s.diagnose(ctx, set, set.Nodes[i])
		if ctx.Err() != nil {
			return
		}
		// и когда судить нечем (known=false), откладываем: иначе такие узлы занимали бы очередь каждую минуту
		s.Stats.SetDiag(name, kind)
		if known && kind != "" {
			s.Logs.Add(fmt.Sprintf("[panel] диагноз узла %s: %s", name, diagText[kind]))
		}
	}
}

func directWorks(ctx context.Context, set *model.Settings) bool {
	c := *set
	if set.Monitor.DirectURL != "" {
		c.Monitor.ProbeURL = set.Monitor.DirectURL
	}
	r := dataProbe(ctx, &c, "direct")
	return !r.Skipped && r.OK
}

// diagnose: known=false — судить нечем.
func (s *Supervisor) diagnose(ctx context.Context, set *model.Settings, n model.Node) (kind string, known bool) {
	if _, err := clashDelay(ctx, set, n.Name, interfaceRecoveryProbeURL, model.DelayTimeoutDefault); err == nil {
		r := dataProbe(ctx, set, n.Name)
		switch {
		case r.Skipped, r.Status != 0: // ответил ошибкой сам сервер проверки — это не про заморозку
			return "", false
		case r.OK:
			return "", true
		case r.Mbit > 0: // файл дошёл целиком, но медленно
			return diagSlow, true
		}
		return diagFrozen, true
	} else if errors.Is(err, errProbeSkipped) {
		return "", false
	}
	if slices.Contains([]string{"hysteria", "hysteria2", "tuic", "wireguard", "awg"}, n.Type) || n.Network == "quic" {
		return diagUDP, true
	}
	if net.ParseIP(n.Server) == nil {
		if _, err := lookupHost(ctx, n.Server); err != nil {
			return diagDNS, true
		}
	}
	open, err := tunnelOpen(probeAddr(set.ProbePort("direct")), net.JoinHostPort(n.Server, strconv.Itoa(n.Port)))
	switch {
	case err != nil:
		return "", false
	case open:
		return diagProxy, true
	}
	return diagAddress, true
}

// tunnelOpen открывает target напрямую через проверочный вход ядра (сама панель в режиме TUN могла бы
// попасть в прокси). Вход отвечает «200» до соединения, поэтому смотрим, не закроет ли он его следом.
func tunnelOpen(proxy, target string) (bool, error) {
	c, err := net.DialTimeout("tcp", proxy, time.Second)
	if err != nil {
		return false, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(diagWait))
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return false, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		return false, nil
	}
	_, err = br.ReadByte()
	var ne net.Error
	return err == nil || (errors.As(err, &ne) && ne.Timeout()), nil
}
