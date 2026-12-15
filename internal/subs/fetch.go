// Package subs ведёт подписки: скачивает их, отбирает узлы по фильтру, подставляет в настройки и умеет держать
// узлы только в оперативной памяти (подписки в ОЗУ).
package subs

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"corepanel/internal/importer"
	"corepanel/internal/model"
)

// Серверы подписок отдают разное в зависимости от User-Agent: ссылки, JSON sing-box, Clash и т. п.
// Пустой user_agent — прежний заголовок панели; «auto» — перебрать и взять ответ с наибольшим числом узлов.
const DefaultAgent = "clash.meta corepanel"

// AutoAgents — заголовки, которые перебираются при user_agent = «auto».
var AutoAgents = []string{DefaultAgent, "sing-box 1.15.0", "v2rayN/7.0"}

// Fetched — скачанная и разобранная подписка.
type Fetched struct {
	importer.Result
	UserAgent string `json:"user_agent"` // каким заголовком получен ответ
}

// Agents возвращает список заголовков User-Agent для настройки подписки.
func Agents(userAgent string) []string {
	switch ua := strings.TrimSpace(userAgent); ua {
	case "":
		return []string{DefaultAgent}
	case "auto":
		return AutoAgents
	default:
		return []string{ua}
	}
}

// CheckURL проверяет адрес подписки: только http(s) с хостом.
func CheckURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("нужен http(s)-адрес подписки")
	}
	return u.String(), nil
}

// Fetch скачивает подписку с каждым из заголовков и берёт ответ с наибольшим числом узлов.
func Fetch(ctx context.Context, c *http.Client, address string, agents []string) (Fetched, error) {
	var best Fetched
	var firstErr error
	got := false
	for _, agent := range agents {
		res, err := fetchOnce(ctx, c, address, agent)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !got || len(res.Nodes) > len(best.Nodes) {
			best, got = Fetched{norm(res), agent}, true
		}
	}
	if !got {
		return best, firstErr
	}
	return best, nil
}

func norm(r importer.Result) importer.Result {
	if r.Nodes == nil {
		r.Nodes = []model.Node{}
	}
	if r.Errors == nil {
		r.Errors = []string{}
	}
	return r
}

func fetchOnce(ctx context.Context, c *http.Client, address, agent string) (importer.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return importer.Result{}, err
	}
	req.Header.Set("User-Agent", agent)
	resp, err := c.Do(req)
	if err != nil {
		return importer.Result{}, fmt.Errorf("не удалось скачать подписку: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return importer.Result{}, fmt.Errorf("сервер подписки ответил %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return importer.Result{}, err
	}
	res := importer.Parse(string(body))
	res.Info = importer.MergeInfo(importer.InfoFromHeaders(resp.Header), res.Info) // заголовки главнее тела
	return res, nil
}
