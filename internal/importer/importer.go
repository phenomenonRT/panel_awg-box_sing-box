// Package importer разбирает ссылки-подписки (vless://, vmess://, …) и
// конфиги WireGuard в узлы единой модели.
package importer

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"corepanel/internal/model"
)

// Result — итог импорта.
type Result struct {
	Nodes  []model.Node `json:"nodes"`
	Errors []string     `json:"errors"`
	// Info — что сообщил провайдер подписки (название, расход трафика, срок). Не хранится.
	Info *SubInfo `json:"info,omitempty"`
}

// Parse принимает произвольный текст: список ссылок, base64-подписку или
// конфиг WireGuard (.conf). Узлы, которые ядро отвергло бы, не добавляются, а попадают в Errors.
func Parse(text string) Result {
	res := parse(text)
	var nodes []model.Node
	for _, n := range res.Nodes {
		n = n.Normalized()
		if p := model.NodeError(n); p != "" {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %s", shorten(n.Name), p))
			continue
		}
		nodes = append(nodes, n)
	}
	res.Nodes = nodes
	return res
}

func parse(text string) Result {
	text = strings.TrimSpace(strings.TrimPrefix(text, "\uFEFF"))
	var res Result
	if text == "" {
		res.Errors = append(res.Errors, "пустой ввод")
		return res
	}
	if r, ok := parseSingboxJSON(jsonText(text)); ok {
		return r
	}
	if (strings.HasPrefix(text, "[") || strings.HasPrefix(text, "{")) && strings.Contains(text, `"awg"`) {
		nodes, err := ParseAWGJSON(text)
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
		}
		res.Nodes = append(res.Nodes, nodes...)
		return res
	}
	if strings.Contains(text, "[Interface]") && strings.Contains(text, "[Peer]") {
		n, err := ParseWireGuardConf(text)
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
		} else {
			res.Nodes = append(res.Nodes, n)
		}
		return res
	}
	text = DecodeSubscription(text)
	var info SubInfo
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			info.parseComment(line)
			continue
		}
		n, err := ParseLink(line)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", shorten(line), err))
			continue
		}
		if isInfoNode(n) { // не сервер, а сведения о подписке: остаток трафика, срок
			info.fromInfoNode(n)
			continue
		}
		res.Nodes = append(res.Nodes, n)
	}
	res.Info = MergeInfo(SubInfo{}, &info)
	if len(res.Nodes) == 0 && len(res.Errors) == 0 {
		res.Errors = append(res.Errors, "не найдено ни одной ссылки")
	}
	return res
}

func shorten(s string) string {
	if r := []rune(s); len(r) > 48 {
		return string(r[:45]) + "…"
	}
	return s
}

// DecodeSubscription раскодирует тело подписки, если оно целиком в base64.
func DecodeSubscription(body string) string {
	body = strings.TrimSpace(body)
	if strings.Contains(body, "://") {
		return body
	}
	if dec, ok := decodeB64(strings.Join(strings.Fields(body), "")); ok && strings.Contains(dec, "://") {
		return dec
	}
	return body
}

func decodeB64(s string) (string, bool) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), true
		}
	}
	return "", false
}

// ParseLink разбирает одну ссылку.
func ParseLink(link string) (model.Node, error) {
	i := strings.Index(link, "://")
	if i < 0 {
		return model.Node{}, fmt.Errorf("не похоже на ссылку")
	}
	switch strings.ToLower(link[:i]) {
	case "vless":
		return parseVLESS(link)
	case "vmess":
		return parseVMess(link)
	case "trojan":
		return parseTrojan(link)
	case "ss":
		return parseSS(link)
	case "hysteria2", "hy2":
		return parseHysteria2(link)
	case "tuic":
		return parseTUIC(link)
	case "socks", "socks5":
		return parseSocks(link)
	case "wireguard", "wg":
		return parseWGLink(link)
	case "mierus":
		return parseMieru(link)
	case "hysteria":
		return parseHysteria(link)
	case "ssh":
		return parseSSH(link)
	case "snell":
		return parseSnell(link)
	case "anytls":
		return parseAnyTLS(link)
	case "http", "https":
		return parseHTTPProxy(link)
	case "naive", "naive+https", "naive+quic", "tt", "trusttunnel":
		return model.Node{}, fmt.Errorf("протокол «%s» не поддерживается: его нет в сборке ядра", link[:i])
	}
	return model.Node{}, fmt.Errorf("протокол «%s» не поддерживается", link[:i])
}

func hostPort(u *url.URL, defPort int) (string, int, error) {
	host := u.Hostname()
	if host == "" {
		return "", 0, fmt.Errorf("не указан сервер")
	}
	port := defPort
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p <= 0 || p > 65535 {
			return "", 0, fmt.Errorf("неверный порт «%s»", ps)
		}
		port = p
	}
	if port == 0 {
		return "", 0, fmt.Errorf("не указан порт")
	}
	return host, port, nil
}

func fragName(u *url.URL, host string, port int) string {
	if f := strings.TrimSpace(u.Fragment); f != "" {
		return f
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// truthy понимает true/1/on/yes (в .conf AmneziaWG флаги пишут как «on» и «off»).
func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "t", "true", "on", "yes", "y", "enable", "enabled":
		return true
	}
	return false
}

func normNetwork(t string) (string, error) {
	switch strings.ToLower(t) {
	case "", "tcp", "raw":
		return "tcp", nil
	case "ws", "websocket":
		return "ws", nil
	case "grpc", "gun":
		return "grpc", nil
	case "h2", "http":
		return "h2", nil
	case "httpupgrade":
		return "httpupgrade", nil
	case "xhttp", "splithttp":
		return "xhttp", nil
	case "quic":
		return "quic", nil
	}
	return "", fmt.Errorf("транспорт «%s» не поддерживается панелью (можно добавить через «Дополнительно»)", t)
}

// applyTransportTLS читает общие параметры транспорта и TLS из query.
func applyTransportTLS(n *model.Node, q url.Values) error {
	net, err := normNetwork(q.Get("type"))
	if err != nil {
		return err
	}
	if net == "tcp" && strings.EqualFold(q.Get("headerType"), "http") {
		net = "h2"
	}
	n.Network = net
	n.Host = q.Get("host")
	n.Path = q.Get("path")
	if net == "grpc" {
		n.ServiceName = q.Get("serviceName")
		if n.ServiceName == "" {
			n.ServiceName = q.Get("service_name")
		}
	}
	if net == "xhttp" {
		if err := applyXHTTP(n, q.Get("mode"), q.Get("extra")); err != nil {
			return err
		}
	}
	switch strings.ToLower(q.Get("security")) {
	case "tls", "xtls":
		n.TLS = true
	case "reality":
		n.TLS = true
		n.Reality = true
	}
	n.SNI = q.Get("sni")
	if n.SNI == "" {
		n.SNI = q.Get("peer")
	}
	n.Fingerprint = q.Get("fp")
	n.ALPN = splitList(q.Get("alpn"))
	n.Insecure = truthy(q.Get("allowInsecure")) || truthy(q.Get("insecure"))
	n.PublicKey = q.Get("pbk")
	n.ShortID = q.Get("sid")
	return nil
}

func parseVLESS(link string) (model.Node, error) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Node{}, err
	}
	host, port, err := hostPort(u, 0)
	if err != nil {
		return model.Node{}, err
	}
	n := model.Node{Type: "vless", Server: host, Port: port, UUID: u.User.Username(), UDP: true}
	if n.UUID == "" {
		return n, fmt.Errorf("нет UUID")
	}
	q := u.Query()
	if err := applyTransportTLS(&n, q); err != nil {
		return n, err
	}
	n.Flow = q.Get("flow")
	if e := q.Get("encryption"); e != "" && e != "none" {
		return n, fmt.Errorf("VLESS Encryption не поддерживается панелью")
	}
	n.Name = fragName(u, host, port)
	return n, nil
}

func parseVMess(link string) (model.Node, error) {
	raw := strings.TrimPrefix(link, link[:strings.Index(link, "://")+3])
	dec, ok := decodeB64(raw)
	if !ok {
		return model.Node{}, fmt.Errorf("не удалось раскодировать base64")
	}
	var j map[string]any
	if err := json.Unmarshal([]byte(dec), &j); err != nil {
		return model.Node{}, fmt.Errorf("неверный JSON: %v", err)
	}
	str := func(k string) string {
		switch v := j[k].(type) {
		case string:
			return v
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
		return ""
	}
	port, _ := strconv.Atoi(str("port"))
	aid, _ := strconv.Atoi(str("aid"))
	n := model.Node{Type: "vmess", Server: str("add"), Port: port, UUID: str("id"), AlterID: aid, Method: str("scy"), UDP: true}
	if n.Server == "" || n.Port == 0 || n.UUID == "" {
		return n, fmt.Errorf("не хватает add/port/id")
	}
	if n.Method == "" {
		n.Method = "auto"
	}
	net, err := normNetwork(str("net"))
	if err != nil {
		return n, err
	}
	if net == "tcp" && str("type") == "http" {
		net = "h2"
	}
	n.Network = net
	n.Host = str("host")
	n.Path = str("path")
	if net == "grpc" {
		n.ServiceName = n.Path
		n.Path = ""
	}
	if net == "xhttp" {
		if err := applyXHTTP(&n, str("type"), str("extra")); err != nil {
			return n, err
		}
	}
	if t := str("tls"); t == "tls" {
		n.TLS = true
	}
	n.SNI = str("sni")
	n.Fingerprint = str("fp")
	n.ALPN = splitList(str("alpn"))
	n.Insecure = truthy(str("allowInsecure"))
	n.Name = strings.TrimSpace(str("ps"))
	if n.Name == "" {
		n.Name = fmt.Sprintf("%s:%d", n.Server, n.Port)
	}
	return n, nil
}

func parseTrojan(link string) (model.Node, error) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Node{}, err
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return model.Node{}, err
	}
	pw := u.User.Username()
	if p, ok := u.User.Password(); ok {
		pw += ":" + p
	}
	n := model.Node{Type: "trojan", Server: host, Port: port, Password: pw, UDP: true, TLS: true}
	if pw == "" {
		return n, fmt.Errorf("нет пароля")
	}
	q := u.Query()
	if err := applyTransportTLS(&n, q); err != nil {
		return n, err
	}
	n.TLS = true
	n.Name = fragName(u, host, port)
	return n, nil
}

func parseSS(link string) (model.Node, error) {
	rest := strings.TrimPrefix(link, "ss://")
	name := ""
	if i := strings.Index(rest, "#"); i >= 0 {
		name, _ = url.PathUnescape(rest[i+1:])
		rest = rest[:i]
	}
	query := ""
	if i := strings.Index(rest, "?"); i >= 0 {
		query = rest[i+1:]
		rest = rest[:i]
	}
	rest = strings.TrimSuffix(rest, "/")
	var userinfo, hostport string
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		userinfo, hostport = rest[:i], rest[i+1:]
		if dec, ok := decodeB64(userinfo); ok && strings.Contains(dec, ":") {
			userinfo = dec
		} else if un, err := url.PathUnescape(userinfo); err == nil {
			userinfo = un
		}
	} else {
		dec, ok := decodeB64(rest)
		if !ok {
			return model.Node{}, fmt.Errorf("не удалось раскодировать ссылку")
		}
		i := strings.LastIndex(dec, "@")
		if i < 0 {
			return model.Node{}, fmt.Errorf("неверный формат")
		}
		userinfo, hostport = dec[:i], dec[i+1:]
	}
	ci := strings.Index(userinfo, ":")
	if ci < 0 {
		return model.Node{}, fmt.Errorf("нет метода шифрования или пароля")
	}
	host, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		return model.Node{}, fmt.Errorf("неверный адрес сервера")
	}
	port, err := strconv.Atoi(ps)
	if err != nil {
		return model.Node{}, fmt.Errorf("неверный порт")
	}
	// в значении плагина «;» разделяет параметры, а url.ParseQuery такие значения отбрасывает
	q, _ := url.ParseQuery(strings.ReplaceAll(query, ";", "%3B"))
	plugin, opts, err := ssPlugin(q.Get("plugin"))
	if err != nil {
		return model.Node{}, err
	}
	n := model.Node{Type: "shadowsocks", Server: host, Port: port, Method: userinfo[:ci], Password: userinfo[ci+1:], UDP: true, Name: strings.TrimSpace(name), Plugin: plugin, PluginOpts: opts}
	if n.Name == "" {
		n.Name = fmt.Sprintf("%s:%d", host, port)
	}
	return n, nil
}

func parseHysteria2(link string) (model.Node, error) {
	// порты вида 443,5000-6000 ломают url.Parse — берём первый
	norm := link
	u, err := url.Parse(norm)
	if err != nil {
		if at := strings.LastIndex(link, "@"); at >= 0 {
			hp := link[at+1:]
			end := len(hp)
			for i, c := range hp {
				if c == '/' || c == '?' || c == '#' {
					end = i
					break
				}
			}
			h := hp[:end]
			if ci := strings.LastIndex(h, ":"); ci >= 0 {
				first := strings.FieldsFunc(h[ci+1:], func(r rune) bool { return r == ',' || r == '-' })
				if len(first) > 0 {
					norm = link[:at+1] + h[:ci+1] + first[0] + hp[end:]
					u, err = url.Parse(norm)
				}
			}
		}
		if err != nil || u == nil {
			return model.Node{}, fmt.Errorf("неверная ссылка")
		}
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return model.Node{}, err
	}
	pw := u.User.Username()
	if p, ok := u.User.Password(); ok {
		pw += ":" + p
	}
	if pw == "" {
		return model.Node{}, fmt.Errorf("нет пароля")
	}
	q := u.Query()
	n := model.Node{Type: "hysteria2", Server: host, Port: port, Password: pw, TLS: true,
		SNI: q.Get("sni"), Insecure: truthy(q.Get("insecure")), ALPN: splitList(q.Get("alpn")),
		Obfs: q.Get("obfs"), ObfsPassword: q.Get("obfs-password")}
	n.Name = fragName(u, host, port)
	return n, nil
}

func parseTUIC(link string) (model.Node, error) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Node{}, err
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return model.Node{}, err
	}
	pw, _ := u.User.Password()
	q := u.Query()
	n := model.Node{Type: "tuic", Server: host, Port: port, UUID: u.User.Username(), Password: pw, TLS: true,
		SNI: q.Get("sni"), ALPN: splitList(q.Get("alpn")), Insecure: truthy(q.Get("allow_insecure")) || truthy(q.Get("insecure")),
		Congestion: q.Get("congestion_control"), UDPRelayMode: q.Get("udp_relay_mode")}
	if n.UUID == "" {
		return n, fmt.Errorf("нет UUID")
	}
	n.Name = fragName(u, host, port)
	return n, nil
}

func parseSocks(link string) (model.Node, error) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Node{}, err
	}
	host, port, err := hostPort(u, 1080)
	if err != nil {
		return model.Node{}, err
	}
	pw, _ := u.User.Password()
	n := model.Node{Type: "socks", Server: host, Port: port, Username: u.User.Username(), Password: pw, UDP: true}
	n.Name = fragName(u, host, port)
	return n, nil
}

func parseWGLink(link string) (model.Node, error) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Node{}, err
	}
	host, port, err := hostPort(u, 51820)
	if err != nil {
		return model.Node{}, err
	}
	q := u.Query()
	n := model.Node{Type: "wireguard", Server: host, Port: port, PrivateKey: u.User.Username(),
		PeerPublicKey: firstNonEmpty(q.Get("publickey"), q.Get("public_key")),
		PreSharedKey:  firstNonEmpty(q.Get("presharedkey"), q.Get("psk")),
		Addresses:     splitList(q.Get("address")), UDP: true}
	if v, err := strconv.Atoi(q.Get("mtu")); err == nil {
		n.MTU = v
	}
	for _, p := range splitList(q.Get("reserved")) {
		if v, err := strconv.Atoi(p); err == nil {
			n.Reserved = append(n.Reserved, v)
		}
	}
	n.Name = fragName(u, host, port)
	return n, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// ParseWireGuardConf разбирает стандартный wg-quick конфиг.
func ParseWireGuardConf(text string) (model.Node, error) {
	n := model.Node{Type: "wireguard", UDP: true, Name: "wireguard"}
	section := ""
	peers := 0
	var amnezia bool
	var awg model.AWG
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexAny(line, "#;"); i == 0 {
			continue
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			if section == "peer" {
				peers++
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch section {
		case "interface":
			switch k {
			case "privatekey":
				n.PrivateKey = v
			case "address":
				n.Addresses = append(n.Addresses, withMasks(splitList(v))...)
			case "mtu":
				n.MTU, _ = strconv.Atoi(v)
			case "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5":
				amnezia = true
				setAWG(&awg, k, v)
			default:
				if setAWGExtra(&awg, k, v) {
					amnezia = true
				}
			}
		case "peer":
			if peers > 1 {
				continue // поддерживается один пир
			}
			switch k {
			case "publickey":
				n.PeerPublicKey = v
			case "presharedkey":
				n.PreSharedKey = v
			case "persistentkeepalive":
				n.Keepalive = v
			case "allowedips":
				n.AllowedIPs = splitList(v)
			case "endpoint":
				h, ps, err := net.SplitHostPort(v)
				if err != nil {
					return n, fmt.Errorf("неверный Endpoint «%s»", v)
				}
				port, err := strconv.Atoi(ps)
				if err != nil || port <= 0 || port > 65535 {
					return n, fmt.Errorf("неверный порт в Endpoint «%s»", v)
				}
				n.Server = strings.Trim(h, "[]")
				n.Port = port
			}
		}
	}
	if n.PrivateKey == "" || n.PeerPublicKey == "" || n.Server == "" || n.Port == 0 || len(n.Addresses) == 0 {
		return n, fmt.Errorf("в конфиге WireGuard не хватает PrivateKey, Address, PublicKey или Endpoint")
	}
	if amnezia {
		n.Type = "awg"
		n.AWG = &awg
		n.Name = fmt.Sprintf("awg-%s", n.Server)
		return n, nil
	}
	n.Name = fmt.Sprintf("wg-%s", n.Server)
	return n, nil
}

func setAWG(a *model.AWG, k, v string) {
	num, _ := strconv.Atoi(v)
	switch k {
	case "jc":
		a.Jc = num
	case "jmin":
		a.Jmin = num
	case "jmax":
		a.Jmax = num
	case "s1":
		a.S1 = num
	case "s2":
		a.S2 = num
	case "s3":
		a.S3 = num
	case "s4":
		a.S4 = num
	case "h1":
		a.H1 = v
	case "h2":
		a.H2 = v
	case "h3":
		a.H3 = v
	case "h4":
		a.H4 = v
	case "i1":
		a.I1 = v
	case "i2":
		a.I2 = v
	case "i3":
		a.I3 = v
	case "i4":
		a.I4 = v
	case "i5":
		a.I5 = v
	}
}

// extraKey приводит имя ключа к виду «headerprotectionkey» — в .conf встречаются и CamelCase, и snake_case.
func extraKey(k string) string {
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(strings.TrimSpace(k)))
}

// setAWGExtra записывает параметры AmneziaWG 3.0; возвращает false, если ключ не из этого набора.
func setAWGExtra(a *model.AWG, k, v string) bool {
	on := func() bool { return truthy(v) }
	switch extraKey(k) {
	case "headerprotectionkey":
		a.HeaderProtectionKey = v
	case "contentpaddingaddition", "contentpadding":
		a.ContentPadding = v
	case "disablecookies":
		a.DisableCookies = on()
	case "randomtrailers":
		a.RandomTrailers = on()
	case "keepalivetimeout":
		a.KeepaliveTimeout = v
	case "maxhandshakeattempts":
		a.MaxHandshakeAttempts = v
	case "rejectaftertime":
		a.RejectAfterTime = v
	case "rekeyaftertime":
		a.RekeyAfterTime = v
	case "rekeytimeout":
		a.RekeyTimeout = v
	default:
		return false
	}
	return true
}

func jStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

func jInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	}
	return 0
}

func jBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return truthy(x)
	}
	return false
}

// withMask дописывает /32 или /128 к адресу без маски.
func withMask(a string) string {
	a = strings.TrimSpace(a)
	if a == "" || strings.Contains(a, "/") {
		return a
	}
	if strings.Contains(a, ":") {
		return a + "/128"
	}
	return a + "/32"
}

func withMasks(list []string) []string {
	out := make([]string, 0, len(list))
	for _, a := range list {
		if a = withMask(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

func jList(v any) []string {
	switch x := v.(type) {
	case string:
		return splitList(x)
	case []any:
		var out []string
		for _, e := range x {
			if s := strings.TrimSpace(jStr(e)); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// ParseAWGJSON разбирает endpoint(ы) типа awg из JSON: массив бэкапа awg-manager
// ([{"tag":…,"endpoint":{…}}]), список endpoints из конфига sing-box или один объект.
func ParseAWGJSON(text string) ([]model.Node, error) {
	var root any
	if err := json.Unmarshal([]byte(text), &root); err != nil {
		return nil, fmt.Errorf("неверный JSON: %v", err)
	}
	var items []any
	switch r := root.(type) {
	case []any:
		items = r
	case map[string]any:
		if eps, ok := r["endpoints"].([]any); ok {
			items = eps
		} else {
			items = []any{r}
		}
	}
	var nodes []model.Node
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		tag := jStr(m["tag"])
		if ep, ok := m["endpoint"].(map[string]any); ok {
			m = ep
		}
		if jStr(m["type"]) != "awg" {
			continue
		}
		if tag == "" {
			tag = jStr(m["tag"])
		}
		n := model.Node{Type: "awg", UDP: true, Name: tag, PrivateKey: jStr(m["private_key"]), Addresses: withMasks(jList(m["address"])), MTU: jInt(m["mtu"]),
			System: jBool(m["useIntegratedTun"])}
		a := model.AWG{Jc: jInt(m["jc"]), Jmin: jInt(m["jmin"]), Jmax: jInt(m["jmax"]), S1: jInt(m["s1"]), S2: jInt(m["s2"]), S3: jInt(m["s3"]), S4: jInt(m["s4"]),
			H1: jStr(m["h1"]), H2: jStr(m["h2"]), H3: jStr(m["h3"]), H4: jStr(m["h4"]),
			I1: jStr(m["i1"]), I2: jStr(m["i2"]), I3: jStr(m["i3"]), I4: jStr(m["i4"]), I5: jStr(m["i5"])}
		for _, k := range []string{"header_protection_key", "content_padding_addition", "disable_cookies", "random_trailers", "keepalive_timeout",
			"max_handshake_attempts", "reject_after_time", "rekey_after_time", "rekey_timeout"} {
			if v, ok := m[k]; ok {
				setAWGExtra(&a, k, jStr(v))
			}
		}
		n.AWG = &a
		if peers, ok := m["peers"].([]any); ok && len(peers) > 0 {
			if pm, ok := peers[0].(map[string]any); ok {
				n.Server = jStr(pm["address"])
				n.Port = jInt(pm["port"])
				n.PeerPublicKey = jStr(pm["public_key"])
				n.PreSharedKey = firstNonEmpty(jStr(pm["preshared_key"]), jStr(pm["pre_shared_key"]))
				n.AllowedIPs = jList(pm["allowed_ips"])
				n.Keepalive = jStr(pm["persistent_keepalive_interval"])
			}
		}
		if n.PrivateKey == "" || n.PeerPublicKey == "" || n.Server == "" || n.Port == 0 || len(n.Addresses) == 0 {
			return nodes, fmt.Errorf("в endpoint «%s» не хватает private_key, address или данных пира (address, port, public_key)", tag)
		}
		if n.Name == "" {
			n.Name = "awg-" + n.Server
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("в JSON не найдено endpoint с type «awg»")
	}
	return nodes, nil
}

// UniqueName подбирает свободное имя, добавляя числовой суффикс.
func UniqueName(base string, used map[string]bool) string {
	base = strings.NewReplacer(",", " ", "\"", "'", "\n", " ", "\r", " ").Replace(strings.TrimSpace(base))
	if base == "" {
		base = "node"
	}
	if r := strings.ToLower(base); r == "direct" || r == "block" || r == "reject" || r == "global" || r == "pass" {
		base += "-node"
	}
	name := base
	for i := 2; used[name]; i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	used[name] = true
	return name
}
