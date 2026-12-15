package importer

import (
	"net/http"
	"strings"
	"testing"
)

// Пример провайдера: служебный «узел» с SNI fake_ip_for_sub_link несёт остаток трафика и не должен
// попадать в список серверов; комментарии тела подписки показываются как пояснения.
const providerSub = `#No Time Limit
#default ⏳ 0.066/3TB
trojan://1@17.10--2026.12.13.time:1710?sni=fake_ip_for_sub_link&security=tls#default%20%E2%8F%B3%200.066%2F3TB
vless://11111111-1111-1111-1111-111111111111@example.com:443?type=ws&security=tls&sni=a.b#real
`

func TestInfoNodeIsNotAServer(t *testing.T) {
	r := Parse(providerSub)
	if len(r.Nodes) != 1 || r.Nodes[0].Name != "real" {
		t.Fatalf("служебный узел не должен быть сервером: %+v", r.Nodes)
	}
	if len(r.Errors) != 0 {
		t.Fatalf("и ошибкой он тоже не является: %v", r.Errors)
	}
	i := r.Info
	used := 0.066
	if i == nil || !i.Traffic || i.Total != 3<<40 || i.Download != int64(used*float64(1<<40)) {
		t.Fatalf("расход из названия: %+v", i)
	}
	if i.Updated != "2026-12-13 17:10" {
		t.Errorf("метка времени провайдера: %q", i.Updated)
	}
	joined := strings.Join(i.Notes, "|")
	if !strings.Contains(joined, "No Time Limit") || !strings.Contains(joined, "default ⏳ 0.066/3TB") {
		t.Errorf("пояснения провайдера потеряны: %v", i.Notes)
	}
}

func TestInfoNodeBase64Subscription(t *testing.T) {
	// то же самое, закодированное целиком в base64
	enc := "I05vIFRpbWUgTGltaXQKdHJvamFuOi8vMUAxNy4xMC0tMjAyNi4xMi4xMy50aW1lOjE3MTA/c25pPWZha2VfaXBfZm9yX3N1Yl9saW5rI3g="
	if r := Parse(enc); len(r.Nodes) != 0 || r.Info == nil || len(r.Info.Notes) == 0 {
		t.Fatalf("%+v", r)
	}
}

func TestRealNodesAreNeverTreatedAsInfo(t *testing.T) {
	for _, l := range []string{
		"trojan://pw@time.example.com:443?sni=example.com#t",
		"vless://11111111-1111-1111-1111-111111111111@real.time:443?security=tls&sni=fake.example#a",
		"hysteria2://pw@10.20.30.40:443?sni=x#h",
	} {
		if r := Parse(l); len(r.Nodes) != 1 || r.Info != nil {
			t.Errorf("%s: %+v", l, r)
		}
	}
}

func TestInfoFromHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Subscription-Userinfo", "upload=455727941; download=6174315083; total=1073741824000; expire=2218532293")
	h.Set("Profile-Title", "base64:TXkgVlBO") // «My VPN»
	h.Set("Profile-Update-Interval", "12")
	h.Set("Profile-Web-Page-Url", "https://example.com/account")
	i := InfoFromHeaders(h)
	if !i.Traffic || i.Upload != 455727941 || i.Download != 6174315083 || i.Total != 1073741824000 || !i.HasExpire || i.Expire != 2218532293 {
		t.Fatalf("трафик и срок: %+v", i)
	}
	if i.Title != "My VPN" || i.UpdateHours != 12 || i.WebPage != "https://example.com/account" {
		t.Fatalf("название, интервал, страница: %+v", i)
	}
}

func TestInfoTitleFallbacksAndSafety(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Disposition", `attachment; filename*=UTF-8''%D0%9C%D0%BE%D1%8F%20%D0%BF%D0%BE%D0%B4%D0%BF%D0%B8%D1%81%D0%BA%D0%B0.yaml`)
	if i := InfoFromHeaders(h); i.Title != "Моя подписка" {
		t.Errorf("название из Content-Disposition: %q", i.Title)
	}
	h = http.Header{}
	h.Set("Profile-Title", "%D0%9C%D0%BE%D0%B9%20VPN")
	h.Set("Profile-Web-Page-Url", "javascript:alert(1)")
	h.Set("Support-Url", "ftp://x.y/z")
	h.Set("Subscription-Userinfo", "total=abc; upload=-5; expire=x")
	i := InfoFromHeaders(h)
	if i.Title != "Мой VPN" || i.WebPage != "" || i.Traffic || i.HasExpire {
		t.Errorf("процентная кодировка, не-http адреса и мусор в числах: %+v", i)
	}
	h = http.Header{}
	h.Set("Profile-Title", "a\x00b​c\n"+strings.Repeat("я", 500))
	if t2 := InfoFromHeaders(h).Title; strings.ContainsAny(t2, "\x00\n") || len([]rune(t2)) > 100 {
		t.Errorf("название не очищено: %q", t2)
	}
}

func TestInfoCommentsAsHeadersAndMerge(t *testing.T) {
	body := "#profile-title: Дом\n#subscription-userinfo: upload=1; download=2; total=10; expire=0\n#profile-update-interval: 6\n" +
		"vless://11111111-1111-1111-1111-111111111111@example.com:443#n\n"
	r := Parse(body)
	i := r.Info
	if i == nil || i.Title != "Дом" || i.Total != 10 || !i.HasExpire || i.Expire != 0 || i.UpdateHours != 6 || len(i.Notes) != 0 {
		t.Fatalf("служебные комментарии: %+v", i)
	}
	// заголовок главнее комментария
	m := MergeInfo(SubInfo{Title: "Из заголовка"}, i)
	if m.Title != "Из заголовка" || m.Total != 10 {
		t.Errorf("слияние: %+v", m)
	}
	if MergeInfo(SubInfo{}, nil) != nil {
		t.Error("пустые сведения должны быть nil")
	}
	var many strings.Builder
	for k := 0; k < 50; k++ {
		many.WriteString("#строка номер " + strings.Repeat("x", k) + "\n")
	}
	many.WriteString("vless://11111111-1111-1111-1111-111111111111@example.com:443#n\n")
	if n := len(Parse(many.String()).Info.Notes); n != maxNotes {
		t.Errorf("пояснений должно быть не больше %d, получили %d", maxNotes, n)
	}
}
