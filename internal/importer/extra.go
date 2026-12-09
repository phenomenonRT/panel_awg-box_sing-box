package importer

// Форматы, которые понимает только amnezia-box (xhttp, mieru), и подписки в виде JSON-конфига sing-box.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"corepanel/internal/model"
)

// applyXHTTP читает режим и extra из ссылки. extra записан именами Xray (camelCase) — ядро ждёт snake_case.
func applyXHTTP(n *model.Node, mode, extra string) error {
	switch mode {
	case "", "none":
		n.XHTTPMode = ""
	case "auto", "packet-up", "stream-up", "stream-one":
		n.XHTTPMode = mode
	default:
		return fmt.Errorf("режим xhttp «%s» не поддерживается", mode)
	}
	if strings.TrimSpace(extra) == "" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(extra), &m); err != nil {
		return fmt.Errorf("неверный JSON в extra: %v", err)
	}
	if _, ok := m["downloadSettings"]; ok {
		return fmt.Errorf("раздельный канал загрузки xhttp (downloadSettings) из ссылки не переносится")
	}
	out := map[string]any{}
	for k, v := range m {
		switch k {
		case "headers": // имена заголовков не меняются
			out[k] = v
		case "xmux":
			if x, ok := v.(map[string]any); ok {
				sx := map[string]any{}
				for xk, xv := range x {
					sx[snake(xk)] = xv
				}
				out[k] = sx
			}
		case "mode", "host", "path":
		default:
			out[snake(k)] = v
		}
	}
	if len(out) > 0 {
		n.XHTTPExtra, _ = json.Marshal(out)
	}
	return nil
}

// snake: xPaddingBytes → x_padding_bytes, noGRPCHeader → no_grpc_header, sessionIDTable → session_id_table.
func snake(s string) string {
	r := []rune(s)
	var b strings.Builder
	for i, c := range r {
		if unicode.IsUpper(c) && i > 0 && (unicode.IsLower(r[i-1]) || (i+1 < len(r) && unicode.IsLower(r[i+1]))) {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToLower(c))
	}
	return b.String()
}

// parseMieru — простая ссылка mierus://логин:пароль@сервер?port=…&protocol=TCP&…
// Пары port/protocol могут повторяться; ядро принимает один транспорт, берётся транспорт первой пары.
func parseMieru(link string) (model.Node, error) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Node{}, fmt.Errorf("неверная ссылка")
	}
	q := u.Query()
	n := model.Node{Type: "mieru", Server: u.Hostname(), UDP: true, Multiplexing: q.Get("multiplexing"), TrafficPattern: q.Get("traffic-pattern")}
	if u.User != nil {
		n.Username = u.User.Username()
		n.Password, _ = u.User.Password()
	}
	if n.Server == "" || n.Username == "" || n.Password == "" {
		return n, fmt.Errorf("не хватает сервера, логина или пароля")
	}
	ports, protos := q["port"], q["protocol"]
	if len(ports) == 0 || len(ports) != len(protos) {
		return n, fmt.Errorf("не указаны пары port и protocol")
	}
	n.MieruTransport = strings.ToUpper(protos[0])
	if n.MieruTransport != "TCP" && n.MieruTransport != "UDP" {
		return n, fmt.Errorf("транспорт mieru — TCP или UDP")
	}
	for i, p := range ports {
		if !strings.EqualFold(protos[i], n.MieruTransport) {
			continue
		}
		lo, hi, isRange := strings.Cut(p, "-")
		a, err := strconv.Atoi(lo)
		b := a
		if isRange && err == nil {
			b, err = strconv.Atoi(hi)
		}
		if err != nil || a < 1 || b > 65535 || a > b {
			return n, fmt.Errorf("неверный порт «%s»", p)
		}
		if !isRange && n.Port == 0 {
			n.Port = a
		} else {
			n.ServerPorts = append(n.ServerPorts, fmt.Sprintf("%d-%d", a, b))
		}
	}
	n.Name = firstNonEmpty(strings.TrimSpace(u.Fragment), q.Get("profile"), n.Server)
	return n, nil
}

// parseHysteria — ссылка Hysteria 1: hysteria://сервер:порт?auth=…&upmbps=…&downmbps=…
func parseHysteria(link string) (model.Node, error) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Node{}, fmt.Errorf("неверная ссылка")
	}
	host, port, err := hostPort(u, 0)
	if err != nil {
		return model.Node{}, err
	}
	q := u.Query()
	if p := q.Get("protocol"); p != "" && p != "udp" {
		return model.Node{}, fmt.Errorf("режим Hysteria «%s» не поддерживается", p)
	}
	n := model.Node{Type: "hysteria", Server: host, Port: port, UDP: true, TLS: true,
		Password: firstNonEmpty(q.Get("auth"), q.Get("auth_str")), SNI: firstNonEmpty(q.Get("peer"), q.Get("sni")),
		ALPN: splitList(q.Get("alpn")), Insecure: truthy(q.Get("insecure")) || truthy(q.Get("allowInsecure")), ObfsPassword: q.Get("obfsParam")}
	n.UpMbps, _ = strconv.Atoi(q.Get("upmbps"))
	n.DownMbps, _ = strconv.Atoi(q.Get("downmbps"))
	hysteriaSpeed(&n)
	n.Name = fragName(u, host, port)
	return n, nil
}

// hysteriaSpeed: без скоростей Hysteria 1 не запускается — берём скромные значения, их можно поправить в узле.
func hysteriaSpeed(n *model.Node) {
	if n.UpMbps <= 0 {
		n.UpMbps = 10
	}
	if n.DownMbps <= 0 {
		n.DownMbps = 50
	}
}

// parseSSH — ssh://логин:пароль@сервер:порт
func parseSSH(link string) (model.Node, error) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Node{}, fmt.Errorf("неверная ссылка")
	}
	host, port, err := hostPort(u, 22)
	if err != nil {
		return model.Node{}, err
	}
	q := u.Query()
	n := model.Node{Type: "ssh", Server: host, Port: port, PrivateKey: firstNonEmpty(q.Get("private_key"), q.Get("pk")),
		HostKey: splitList(firstNonEmpty(q.Get("host_key"), q.Get("hk")))}
	if u.User != nil {
		n.Username = u.User.Username()
		n.Password, _ = u.User.Password()
	}
	if n.Username == "" || (n.Password == "" && n.PrivateKey == "") {
		return n, fmt.Errorf("не хватает логина, пароля или ключа")
	}
	n.Name = fragName(u, host, port)
	return n, nil
}

// snellVersion: клиент ядра знает версии 4 и 6; сервер версии 5 принимает клиентов 4.
func snellVersion(v string) (int, error) {
	switch v {
	case "", "4", "5":
		return 4, nil
	case "6":
		return 6, nil
	}
	return 0, fmt.Errorf("версия Snell «%s» не поддерживается", v)
}

// parseSnell — snell://psk@сервер:порт?version=4&obfs=http&obfs-host=…
func parseSnell(link string) (model.Node, error) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Node{}, fmt.Errorf("неверная ссылка")
	}
	host, port, err := hostPort(u, 0)
	if err != nil {
		return model.Node{}, err
	}
	q := u.Query()
	n := model.Node{Type: "snell", Server: host, Port: port, UDP: true,
		Password:     q.Get("psk"),
		SnellUserKey: firstNonEmpty(q.Get("userkey"), q.Get("user_key")),
		SnellMode:    q.Get("mode"),
		Obfs:         firstNonEmpty(q.Get("obfs"), q.Get("obfs_mode"), q.Get("obfs-mode")),
		Host:         firstNonEmpty(q.Get("obfs-host"), q.Get("obfs_host"))}
	if u.User != nil && n.Password == "" {
		n.Password = u.User.Username()
	}
	if n.Password == "" {
		return n, fmt.Errorf("не указан пароль")
	}
	if n.SnellVersion, err = snellVersion(q.Get("version")); err != nil {
		return n, err
	}
	n.Name = fragName(u, host, port)
	return n, nil
}

// ssPlugin разбирает «имя;параметры» SIP003; ядро умеет obfs-local и v2ray-plugin.
func ssPlugin(v string) (name, opts string, err error) {
	name, opts, _ = strings.Cut(v, ";")
	switch name {
	case "", "obfs-local", "v2ray-plugin":
		return name, opts, nil
	case "simple-obfs":
		return "obfs-local", opts, nil
	}
	return "", "", fmt.Errorf("плагин shadowsocks «%s» не поддерживается", name)
}

// parseAnyTLS — anytls://пароль@сервер:порт?sni=…&insecure=1
func parseAnyTLS(link string) (model.Node, error) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Node{}, fmt.Errorf("неверная ссылка")
	}
	host, port, err := hostPort(u, 443)
	if err != nil {
		return model.Node{}, err
	}
	n := model.Node{Type: "anytls", Server: host, Port: port, UDP: true}
	if u.User != nil {
		n.Password = u.User.Username()
	}
	if n.Password == "" {
		return n, fmt.Errorf("не указан пароль")
	}
	if err := applyTransportTLS(&n, u.Query()); err != nil {
		return n, err
	}
	n.Network, n.TLS = "", true
	n.Name = fragName(u, host, port)
	return n, nil
}

// parseHTTPProxy — http(s)://логин:пароль@сервер:порт. Только с логином, портом и без пути: иначе это
// обычный веб-адрес (например, ссылка на канал в теле подписки), а не прокси.
func parseHTTPProxy(link string) (model.Node, error) {
	u, err := url.Parse(link)
	if err != nil || u.User == nil || u.Port() == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
		return model.Node{}, fmt.Errorf("это веб-адрес, а не прокси: подписку добавляют по URL отдельно")
	}
	host, port, err := hostPort(u, 0)
	if err != nil {
		return model.Node{}, err
	}
	pw, _ := u.User.Password()
	n := model.Node{Type: "http", Server: host, Port: port, Username: u.User.Username(), Password: pw, TLS: strings.EqualFold(u.Scheme, "https")}
	n.Name = fragName(u, host, port)
	return n, nil
}

// jsonText возвращает сам текст, а для подписки в base64 — раскодированный JSON.
func jsonText(text string) string {
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		return text
	}
	if dec, ok := decodeB64(strings.Join(strings.Fields(text), "")); ok {
		return strings.TrimSpace(dec)
	}
	return text
}

type jmap = map[string]any

func jObj(v any) jmap {
	m, _ := v.(map[string]any)
	return m
}

// parseSingboxJSON разбирает конфиг sing-box (outbounds и endpoints) или массив таких выходов.
// ok=false — это не он, пусть разбирают другие.
func parseSingboxJSON(text string) (Result, bool) {
	var root any
	if json.Unmarshal([]byte(text), &root) != nil {
		return Result{}, false
	}
	var items []any
	switch r := root.(type) {
	case jmap:
		outs, ok := r["outbounds"].([]any)
		if !ok {
			return Result{}, false
		}
		eps, _ := r["endpoints"].([]any)
		items = append(append(items, outs...), eps...)
	case []any:
		for _, it := range r {
			if m := jObj(it); m["server"] == nil || jStr(m["type"]) == "" {
				return Result{}, false
			}
		}
		items = r
	}
	var res Result
	for _, it := range items {
		m := jObj(it)
		typ, tag := jStr(m["type"]), strings.TrimSpace(jStr(m["tag"]))
		switch typ {
		case "", "selector", "urltest", "fallback", "direct", "block", "dns":
			continue // служебные выходы: группы в панели настраиваются отдельно
		}
		n, err := singboxNode(typ, m)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", shorten(firstNonEmpty(tag, typ)), err))
			continue
		}
		n.Name = firstNonEmpty(tag, fmt.Sprintf("%s:%d", n.Server, n.Port))
		res.Nodes = append(res.Nodes, n)
	}
	if len(res.Nodes) == 0 && len(res.Errors) == 0 {
		res.Errors = append(res.Errors, "в JSON нет узлов")
	}
	return res, true
}

func singboxNode(typ string, m jmap) (model.Node, error) {
	if d := jStr(m["detour"]); d != "" && d != "direct" {
		return model.Node{}, fmt.Errorf("цепочка через другой выход (detour) не переносится")
	}
	if typ == "awg" {
		b, _ := json.Marshal(m)
		nodes, err := ParseAWGJSON(string(b))
		if err != nil {
			return model.Node{}, err
		}
		return nodes[0], nil
	}
	n := model.Node{Type: typ, Server: jStr(m["server"]), Port: jInt(m["server_port"]), UDP: jStr(m["network"]) != "tcp",
		UUID: jStr(m["uuid"]), Password: jStr(m["password"]), Username: jStr(m["username"])}
	switch typ {
	case "vless":
		n.Flow = jStr(m["flow"])
		if e := jStr(m["encryption"]); e != "" && e != "none" {
			return n, fmt.Errorf("VLESS Encryption не поддерживается панелью")
		}
	case "vmess":
		n.Method, n.AlterID = firstNonEmpty(jStr(m["security"]), "auto"), jInt(m["alter_id"])
	case "trojan", "anytls", "socks", "http":
		if v := jStr(m["version"]); typ == "socks" && v != "" && v != "5" {
			return n, fmt.Errorf("поддерживается только SOCKS5")
		}
	case "shadowsocks":
		n.Method = jStr(m["method"])
		name, _, err := ssPlugin(jStr(m["plugin"]))
		if err != nil {
			return n, err
		}
		n.Plugin, n.PluginOpts = name, jStr(m["plugin_opts"])
	case "hysteria2":
		n.UpMbps, n.DownMbps = jInt(m["up_mbps"]), jInt(m["down_mbps"])
		o := jObj(m["obfs"])
		n.Obfs, n.ObfsPassword = jStr(o["type"]), jStr(o["password"])
	case "tuic":
		n.Congestion, n.UDPRelayMode = jStr(m["congestion_control"]), jStr(m["udp_relay_mode"])
	case "mieru":
		n.MieruTransport = strings.ToUpper(jStr(m["transport"]))
		n.ServerPorts = jList(m["server_ports"])
		n.Multiplexing, n.TrafficPattern = jStr(m["multiplexing"]), jStr(m["traffic_pattern"])
	case "hysteria":
		n.Password, n.ObfsPassword = jStr(m["auth_str"]), jStr(m["obfs"])
		if dec, ok := decodeB64(jStr(m["auth"])); ok && n.Password == "" {
			n.Password = dec
		}
		n.UpMbps, n.DownMbps = jInt(m["up_mbps"]), jInt(m["down_mbps"])
		hysteriaSpeed(&n)
	case "ssh":
		n.Username = jStr(m["user"])
		n.PrivateKey = strings.Join(jLines(m["private_key"]), "\n")
		n.HostKey = jLines(m["host_key"])
	case "snell":
		n.Password, n.SnellUserKey, n.SnellMode = jStr(m["psk"]), jStr(m["userkey"]), jStr(m["mode"])
		n.Obfs, n.Host = jStr(m["obfs_mode"]), jStr(m["obfs_host"])
		var err error
		v := ""
		if x := jInt(m["version"]); x != 0 {
			v = strconv.Itoa(x)
		}
		if n.SnellVersion, err = snellVersion(v); err != nil {
			return n, err
		}
	case "wireguard":
		return singboxWireGuard(m)
	default:
		return n, fmt.Errorf("протокол «%s» не поддерживается", typ)
	}
	if n.Server == "" || (n.Port == 0 && len(n.ServerPorts) == 0) {
		return n, fmt.Errorf("не указан сервер или порт")
	}
	if t := jObj(m["tls"]); jBool(t["enabled"]) {
		n.TLS, n.SNI, n.Insecure = true, jStr(t["server_name"]), jBool(t["insecure"])
		n.ALPN = jList(t["alpn"])
		if u := jObj(t["utls"]); jBool(u["enabled"]) {
			n.Fingerprint = jStr(u["fingerprint"])
		}
		if r := jObj(t["reality"]); jBool(r["enabled"]) {
			n.Reality, n.PublicKey, n.ShortID = true, jStr(r["public_key"]), jStr(r["short_id"])
		}
	}
	return n, singboxTransport(&n, jObj(m["transport"]))
}

func singboxTransport(n *model.Node, t jmap) error {
	if n.Type != "vless" && n.Type != "vmess" && n.Type != "trojan" {
		return nil
	}
	net, err := normNetwork(jStr(t["type"]))
	if err != nil {
		return err
	}
	n.Network, n.Path, n.ServiceName = net, jStr(t["path"]), jStr(t["service_name"])
	if h := jList(t["host"]); len(h) > 0 {
		n.Host = h[0]
	}
	if h := jObj(t["headers"]); n.Host == "" && net != "xhttp" {
		if l := jList(h["Host"]); len(l) > 0 {
			n.Host = l[0]
		}
	}
	if net != "xhttp" {
		return nil
	}
	n.XHTTPMode = jStr(t["mode"])
	if t["download"] != nil && jObj(jObj(t["download"]))["detour"] != nil {
		return fmt.Errorf("цепочка через другой выход (detour) не переносится")
	}
	extra := jmap{}
	for k, v := range t {
		if k != "type" && k != "mode" && k != "host" && k != "path" {
			extra[k] = v
		}
	}
	if len(extra) > 0 {
		n.XHTTPExtra, _ = json.Marshal(extra)
	}
	return nil
}

// singboxWireGuard — endpoint wireguard (peers) или прежний вид outbound (local_address, peer_public_key).
func singboxWireGuard(m jmap) (model.Node, error) {
	n := model.Node{Type: "wireguard", UDP: true, PrivateKey: jStr(m["private_key"]), MTU: jInt(m["mtu"]),
		Addresses: withMasks(jList(firstSet(m["address"], m["local_address"]))), Server: jStr(m["server"]), Port: jInt(m["server_port"]),
		PeerPublicKey: jStr(m["peer_public_key"]), PreSharedKey: jStr(m["pre_shared_key"])}
	reserved := m["reserved"]
	if peers, ok := m["peers"].([]any); ok && len(peers) > 0 {
		p := jObj(peers[0])
		n.Server = firstNonEmpty(jStr(p["address"]), jStr(p["server"]), n.Server)
		if port := jInt(firstSet(p["port"], p["server_port"])); port != 0 {
			n.Port = port
		}
		n.PeerPublicKey = firstNonEmpty(jStr(p["public_key"]), n.PeerPublicKey)
		n.PreSharedKey = firstNonEmpty(jStr(p["pre_shared_key"]), n.PreSharedKey)
		n.AllowedIPs = jList(p["allowed_ips"])
		reserved = firstSet(p["reserved"], reserved)
	}
	if r, ok := reserved.([]any); ok {
		for _, v := range r {
			n.Reserved = append(n.Reserved, jInt(v))
		}
	}
	if n.PrivateKey == "" || n.PeerPublicKey == "" || n.Server == "" || n.Port == 0 || len(n.Addresses) == 0 {
		return n, fmt.Errorf("не хватает ключей, адреса или сервера WireGuard")
	}
	return n, nil
}

// jLines — строка или список строк без разбиения по запятым (ключи SSH).
func jLines(v any) []string {
	if s, ok := v.(string); ok && s != "" {
		return []string{s}
	}
	var out []string
	l, _ := v.([]any)
	for _, x := range l {
		out = append(out, jStr(x))
	}
	return out
}

func firstSet(v ...any) any {
	for _, x := range v {
		if x != nil {
			return x
		}
	}
	return nil
}
