package importer

import (
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"corepanel/internal/model"
)

// SubInfo — сведения о подписке, которые отдаёт сервер: название, расход трафика, срок. Нигде не хранится:
// запрашивается по требованию и показывается только в интерфейсе.
type SubInfo struct {
	Title       string   `json:"title,omitempty"`
	Upload      int64    `json:"upload,omitempty"`   // байт отправлено
	Download    int64    `json:"download,omitempty"` // байт получено
	Total       int64    `json:"total,omitempty"`    // лимит, байт; 0 — не сообщён
	Traffic     bool     `json:"traffic,omitempty"`  // сервер сообщил расход или лимит
	HasExpire   bool     `json:"has_expire,omitempty"`
	Expire      int64    `json:"expire,omitempty"` // unix-время окончания; при has_expire и 0 — без срока
	UpdateHours int      `json:"update_hours,omitempty"`
	WebPage     string   `json:"web_page,omitempty"`
	Updated     string   `json:"updated,omitempty"` // метка времени провайдера из служебного узла
	Notes       []string `json:"notes,omitempty"`   // строки-комментарии и названия служебных узлов
}

func (i *SubInfo) empty() bool {
	return i.Title == "" && !i.Traffic && !i.HasExpire && i.UpdateHours == 0 && i.WebPage == "" && i.Updated == "" && len(i.Notes) == 0
}

const (
	maxNotes   = 12
	maxNoteLen = 200
)

// clean убирает управляющие символы и обрезает строку: текст приходит от стороннего сервера.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == 0xFEFF || r == 0x200B {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max-1]) + "…"
	}
	return s
}

func (i *SubInfo) addNote(s string) {
	s = clean(s, maxNoteLen)
	if s == "" || len(i.Notes) >= maxNotes {
		return
	}
	for _, n := range i.Notes {
		if n == s {
			return
		}
	}
	i.Notes = append(i.Notes, s)
}

// parseUserinfo разбирает «upload=1; download=2; total=3; expire=4» (заголовок Subscription-Userinfo).
func (i *SubInfo) parseUserinfo(v string) {
	for _, part := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		if err != nil || f < 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "upload":
			i.Upload, i.Traffic = int64(f), true
		case "download":
			i.Download, i.Traffic = int64(f), true
		case "total":
			i.Total, i.Traffic = int64(f), true
		case "expire":
			i.Expire, i.HasExpire = int64(f), true
		}
	}
}

// decodeTitle понимает «base64:…», проценты-кодировку и обычный текст.
func decodeTitle(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 7 && strings.EqualFold(s[:7], "base64:") {
		if dec, ok := decodeB64(s[7:]); ok && utf8.ValidString(dec) {
			return clean(dec, 100)
		}
	}
	if strings.Contains(s, "%") {
		if u, err := url.PathUnescape(s); err == nil && utf8.ValidString(u) {
			s = u
		}
	}
	return clean(s, 100)
}

// InfoFromHeaders достаёт сведения из заголовков ответа сервера подписки.
func InfoFromHeaders(h http.Header) SubInfo {
	var i SubInfo
	if v := h.Get("Subscription-Userinfo"); v != "" {
		i.parseUserinfo(v)
	}
	if v := h.Get("Profile-Title"); v != "" {
		i.Title = decodeTitle(v)
	}
	if i.Title == "" {
		if _, params, err := mime.ParseMediaType(h.Get("Content-Disposition")); err == nil {
			if name := params["filename"]; name != "" {
				for _, ext := range []string{".yaml", ".yml", ".json", ".txt", ".conf"} {
					name = strings.TrimSuffix(name, ext)
				}
				i.Title = clean(name, 100)
			}
		}
	}
	if v, err := strconv.Atoi(strings.TrimSpace(h.Get("Profile-Update-Interval"))); err == nil && v > 0 && v < 24*365 {
		i.UpdateHours = v
	}
	if v := strings.TrimSpace(h.Get("Profile-Web-Page-Url")); v != "" {
		i.WebPage = webURL(v)
	}
	if i.WebPage == "" {
		i.WebPage = webURL(strings.TrimSpace(h.Get("Support-Url")))
	}
	if v := h.Get("Announce"); v != "" {
		i.addNote(decodeTitle(v))
	}
	return i
}

func webURL(s string) string {
	if u, err := url.Parse(s); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && len(s) <= 300 {
		return s
	}
	return ""
}

// MergeInfo объединяет сведения: что есть в a, то главнее (обычно a — заголовки, b — тело подписки).
func MergeInfo(a SubInfo, b *SubInfo) *SubInfo {
	if b != nil {
		if a.Title == "" {
			a.Title = b.Title
		}
		if !a.Traffic {
			a.Upload, a.Download, a.Total, a.Traffic = b.Upload, b.Download, b.Total, b.Traffic
		}
		if !a.HasExpire {
			a.Expire, a.HasExpire = b.Expire, b.HasExpire
		}
		if a.UpdateHours == 0 {
			a.UpdateHours = b.UpdateHours
		}
		if a.WebPage == "" {
			a.WebPage = b.WebPage
		}
		if a.Updated == "" {
			a.Updated = b.Updated
		}
		for _, n := range b.Notes {
			a.addNote(n)
		}
	}
	if a.empty() {
		return nil
	}
	return &a
}

// parseComment разбирает строку-комментарий тела подписки. «#profile-title: …» и подобные — те же сведения,
// что и в заголовках; остальное — пояснения провайдера («#No Time Limit»).
func (i *SubInfo) parseComment(line string) {
	text := strings.TrimSpace(strings.TrimLeft(line, "#"))
	if text == "" {
		return
	}
	if k, v, ok := strings.Cut(text, ":"); ok {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "profile-title":
			if i.Title == "" {
				i.Title = decodeTitle(v)
			}
			return
		case "subscription-userinfo":
			if !i.Traffic && !i.HasExpire {
				i.parseUserinfo(v)
			}
			return
		case "profile-update-interval":
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 && n < 24*365 {
				i.UpdateHours = n
			}
			return
		case "profile-web-page-url", "support-url":
			if i.WebPage == "" {
				i.WebPage = webURL(strings.TrimSpace(v))
			}
			return
		}
	}
	i.addNote(text)
}

// Служебные «узлы»: провайдер кладёт в список ссылку-пустышку, чтобы в клиенте отобразить остаток трафика или срок.
// У неё особое имя SNI либо фиктивный адрес вида «17.10--2026.12.13.time». Серверами они не являются.
var fakeTime = regexp.MustCompile(`^(\d{1,2})\.(\d{2})--(\d{4})\.(\d{2})\.(\d{2})\.time$`)

func isInfoNode(n model.Node) bool {
	return strings.EqualFold(n.SNI, "fake_ip_for_sub_link") || strings.EqualFold(n.Server, "fake_ip_for_sub_link") ||
		fakeTime.MatchString(strings.ToLower(n.Server))
}

// used/total в названии служебного узла: «0.066/3TB», «12.5GB / 100 GB». Единица при расходе по умолчанию та же, что у лимита.
var trafficInName = regexp.MustCompile(`(?i)(\d+(?:[.,]\d+)?)\s*(kb|mb|gb|tb|\x{043a}\x{0431}|\x{043c}\x{0431}|\x{0433}\x{0431}|\x{0442}\x{0431})?\s*/\s*(\d+(?:[.,]\d+)?)\s*(kb|mb|gb|tb|\x{043a}\x{0431}|\x{043c}\x{0431}|\x{0433}\x{0431}|\x{0442}\x{0431})`)

func unitBytes(u string) float64 {
	switch strings.ToLower(u) {
	case "kb", "\u043a\u0431":
		return 1 << 10
	case "mb", "\u043c\u0431":
		return 1 << 20
	case "gb", "\u0433\u0431":
		return 1 << 30
	case "tb", "\u0442\u0431":
		return 1 << 40
	}
	return 0
}

func (i *SubInfo) fromInfoNode(n model.Node) {
	i.addNote(n.Name)
	if m := fakeTime.FindStringSubmatch(strings.ToLower(n.Server)); m != nil {
		h, _ := strconv.Atoi(m[1])
		mi, _ := strconv.Atoi(m[2])
		y, _ := strconv.Atoi(m[3])
		mo, _ := strconv.Atoi(m[4])
		d, _ := strconv.Atoi(m[5])
		if h < 24 && mi < 60 && mo >= 1 && mo <= 12 && d >= 1 && d <= 31 {
			i.Updated = time.Date(y, time.Month(mo), d, h, mi, 0, 0, time.UTC).Format("2006-01-02 15:04")
		}
	}
	if m := trafficInName.FindStringSubmatch(n.Name); m != nil && !i.Traffic {
		unit := unitBytes(m[4])
		used, err1 := strconv.ParseFloat(strings.ReplaceAll(m[1], ",", "."), 64)
		total, err2 := strconv.ParseFloat(strings.ReplaceAll(m[3], ",", "."), 64)
		if err1 == nil && err2 == nil && total > 0 {
			uu := unit
			if m[2] != "" {
				uu = unitBytes(m[2])
			}
			i.Download, i.Total, i.Traffic = int64(used*uu), int64(total*unit), true
		}
	}
}
