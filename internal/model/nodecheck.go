package model

// Проверки того, что ядро действительно примет узел. Один узел, отвергнутый ядром, не даёт запустить
// весь конфиг, поэтому такие узлы отсеиваются при импорте и называются по имени перед запуском.
// Условия взяты из исходников и документации amnezia-box 1.15 (sing-box).

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

func set(v ...string) map[string]bool {
	m := map[string]bool{}
	for _, s := range v {
		m[s] = true
	}
	return m
}

var (
	utlsPrints = set("", "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized",
		"chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk")
	ssMethods = set("2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "none",
		"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
		"aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20")
	vmessMethods = set("", "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-ctr")
	mieruMux     = set("", "MULTIPLEXING_DEFAULT", "MULTIPLEXING_OFF", "MULTIPLEXING_LOW", "MULTIPLEXING_MIDDLE", "MULTIPLEXING_HIGH")
	uuidHex      = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
)

// Normalized возвращает копию узла, в которой безвредные расхождения в записи (синонимы других клиентов,
// лишние параметры) приведены к виду, понятному ядру. Сам узел не меняется.
func (n Node) Normalized() Node {
	lower := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	if n.Fingerprint != "" {
		switch fp := lower(n.Fingerprint); {
		case utlsPrints[fp]:
			n.Fingerprint = fp
		case fp == "none" || fp == "unsafe":
			n.Fingerprint = ""
		default:
			n.Fingerprint = "chrome"
		}
	}
	if n.Reality {
		n.PublicKey = strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(strings.TrimSpace(n.PublicKey))
		n.ShortID = strings.TrimSpace(n.ShortID)
	}
	switch n.Type {
	case "vless":
		switch n.Flow {
		case "none":
			n.Flow = ""
		case "xtls-rprx-vision-udp443":
			n.Flow = "xtls-rprx-vision"
		}
	case "vmess":
		if n.Method = lower(n.Method); n.Method == "chacha20-ietf-poly1305" {
			n.Method = "chacha20-poly1305"
		}
	case "shadowsocks":
		switch n.Method = lower(n.Method); n.Method {
		case "chacha20-poly1305":
			n.Method = "chacha20-ietf-poly1305"
		case "xchacha20-poly1305":
			n.Method = "xchacha20-ietf-poly1305"
		case "plain":
			n.Method = "none"
		}
	case "tuic":
		switch lower(n.Congestion) {
		case "bbr", "cubic", "new_reno":
			n.Congestion = lower(n.Congestion)
		case "reno", "newreno", "new-reno":
			n.Congestion = "new_reno"
		default:
			n.Congestion = ""
		}
	case "hysteria2":
		if n.Obfs == "none" {
			n.Obfs = ""
		}
	case "snell":
		if n.Obfs == "none" || n.Obfs == "off" {
			n.Obfs = ""
		}
	case "mieru":
		if m := strings.ToUpper(strings.TrimSpace(n.Multiplexing)); m != "" && !strings.HasPrefix(m, "MULTIPLEXING_") {
			n.Multiplexing = "MULTIPLEXING_" + m
		} else {
			n.Multiplexing = m
		}
	case "wireguard", "awg":
		n.Addresses, n.AllowedIPs = prefixes(n.Addresses), prefixes(n.AllowedIPs)
	}
	if n.Network == "xhttp" {
		n.XHTTPExtra = cleanXHTTP(n.XHTTPExtra)
	}
	return n
}

// prefixes дописывает маску к адресам без неё.
func prefixes(list []string) []string {
	if list == nil {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, a := range list {
		a = strings.TrimSpace(a)
		if ip, err := netip.ParseAddr(a); err == nil {
			a = netip.PrefixFrom(ip, ip.BitLen()).String()
		}
		out = append(out, a)
	}
	return out
}

func keyOf(enc *base64.Encoding, s string) bool {
	b, err := enc.DecodeString(s)
	return err == nil && len(b) == 32
}

// CoreProblem объясняет, почему ядро отвергло бы узел; "" — причин не найдено.
// Незаполненные обязательные поля проверяет Validate. Вызывать для Normalized().
func (n Node) CoreProblem() string {
	tlsOn := n.TLS || n.Reality
	switch n.Type {
	case "trojan", "hysteria", "hysteria2", "tuic", "anytls":
		tlsOn = true
	}
	if n.Reality && n.PublicKey != "" {
		switch n.Type {
		case "hysteria", "hysteria2", "tuic":
			return "Reality не работает с QUIC-протоколами"
		}
		if !keyOf(base64.RawURLEncoding, n.PublicKey) {
			return "неверный public key Reality"
		}
		if b, err := hex.DecodeString(n.ShortID); err != nil || len(b) > 8 {
			return "неверный short id Reality: чётное число hex-символов, не больше 16"
		}
	}
	switch n.Type {
	case "vless", "vmess", "trojan":
		if n.Network == "quic" && !tlsOn {
			return "транспорт quic работает только с TLS"
		}
		if n.Network == "xhttp" {
			if p := xhttpProblem(n.XHTTPMode, n.XHTTPExtra); p != "" {
				return p
			}
		}
	}
	switch n.Type {
	case "vless":
		if n.Flow != "" && n.Flow != "xtls-rprx-vision" {
			return fmt.Sprintf("flow «%s» не поддерживается ядром", n.Flow)
		}
	case "vmess":
		if !vmessMethods[n.Method] {
			return fmt.Sprintf("шифрование VMess «%s» не поддерживается ядром", n.Method)
		}
	case "shadowsocks":
		return n.shadowsocksProblem()
	case "tuic":
		id := strings.NewReplacer("urn:uuid:", "", "{", "", "}", "", "-", "").Replace(n.UUID)
		if n.UUID != "" && !uuidHex.MatchString(id) {
			return "неверный UUID"
		}
	case "hysteria2":
		if n.Obfs != "" {
			if n.Obfs != "salamander" && n.Obfs != "gecko" {
				return fmt.Sprintf("обфускация «%s» не поддерживается ядром", n.Obfs)
			}
			if n.ObfsPassword == "" {
				return "не указан пароль обфускации"
			}
		}
	case "snell":
		switch {
		case n.SnellVersion == 4 && n.Obfs != "" && n.Obfs != "http":
			return fmt.Sprintf("обфускация Snell «%s» не поддерживается ядром", n.Obfs)
		case n.SnellVersion == 6 && !set("", "default", "unshaped", "unsafe-raw")[n.SnellMode]:
			return fmt.Sprintf("режим Snell «%s» не поддерживается ядром", n.SnellMode)
		case n.SnellVersion == 6 && n.Password != "" && (len(n.Password) < 12 || len(n.Password) > 255):
			return "пароль Snell 6 должен быть длиной от 12 до 255 байт"
		}
	case "mieru":
		if !mieruMux[n.Multiplexing] {
			return fmt.Sprintf("мультиплексирование «%s» не поддерживается ядром", n.Multiplexing)
		}
		for _, r := range n.ServerPorts {
			lo, hi, ok := strings.Cut(r, "-")
			a, err1 := strconv.Atoi(lo)
			b, err2 := strconv.Atoi(hi)
			if !ok || err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
				return fmt.Sprintf("неверный диапазон портов «%s»", r)
			}
		}
		if n.TrafficPattern != "" {
			if _, err := base64.StdEncoding.DecodeString(n.TrafficPattern); err != nil {
				return "неверный traffic pattern"
			}
		}
	case "ssh":
		return n.sshProblem()
	case "wireguard", "awg":
		for _, k := range []struct{ name, v string }{{"приватный ключ", n.PrivateKey}, {"публичный ключ пира", n.PeerPublicKey}, {"pre-shared key", n.PreSharedKey}} {
			if k.v != "" && !keyOf(base64.StdEncoding, k.v) {
				return "неверный " + k.name
			}
		}
		for _, a := range append(append([]string{}, n.Addresses...), n.AllowedIPs...) {
			if _, err := netip.ParsePrefix(a); err != nil {
				return fmt.Sprintf("неверный адрес «%s»", a)
			}
		}
		if len(n.Reserved) != 0 && len(n.Reserved) != 3 {
			return "reserved — это ровно три числа"
		}
	}
	return ""
}

func (n Node) shadowsocksProblem() string {
	if n.Method != "" && !ssMethods[n.Method] {
		return fmt.Sprintf("метод шифрования «%s» не поддерживается ядром", n.Method)
	}
	if strings.HasPrefix(n.Method, "2022-") && n.Password != "" {
		size := 32
		if n.Method == "2022-blake3-aes-128-gcm" {
			size = 16
		}
		for _, k := range strings.Split(n.Password, ":") {
			if b, err := base64.StdEncoding.DecodeString(k); err != nil || len(b) < size {
				return fmt.Sprintf("для %s пароль — ключ в base64 длиной %d байт", n.Method, size)
			}
		}
	}
	opt := func(key string) (string, bool) {
		for _, p := range strings.Split(n.PluginOpts, ";") {
			if k, v, ok := strings.Cut(p, "="); ok && k == key {
				return v, true
			}
		}
		return "", false
	}
	switch n.Plugin {
	case "":
	case "obfs-local":
		if v, ok := opt("obfs"); ok && v != "http" && v != "tls" {
			return fmt.Sprintf("режим obfs «%s» не поддерживается ядром", v)
		}
	case "v2ray-plugin":
		if v, ok := opt("mode"); ok && v != "websocket" && v != "quic" {
			return fmt.Sprintf("режим v2ray-plugin «%s» не поддерживается ядром", v)
		}
	default:
		return fmt.Sprintf("плагин shadowsocks «%s» не поддерживается", n.Plugin)
	}
	return ""
}

func (n Node) sshProblem() string {
	if n.PrivateKey != "" {
		block, _ := pem.Decode([]byte(strings.TrimSpace(n.PrivateKey)))
		if block == nil || !strings.HasSuffix(block.Type, "PRIVATE KEY") {
			return "приватный ключ SSH не в формате PEM/OpenSSH"
		}
		// у ключа OpenSSH имя шифра идёт сразу за подписью формата: «none» — без пароля
		const magic = "openssh-key-v1\x00"
		encrypted := strings.Contains(block.Type, "ENCRYPTED") || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED")
		if b := block.Bytes; bytes.HasPrefix(b, []byte(magic)) && !bytes.HasPrefix(b[len(magic):], []byte("\x00\x00\x00\x04none")) {
			encrypted = true
		}
		if encrypted {
			return "приватный ключ SSH защищён паролем — такой не поддерживается"
		}
	}
	for _, k := range n.HostKey {
		f := strings.Fields(k)
		ok := false
		// «тип base64» с необязательными параметрами впереди и комментарием позади
		for i := 0; i+1 < len(f) && !ok; i++ {
			if strings.HasPrefix(f[i], "ssh-") || strings.HasPrefix(f[i], "ecdsa-") || strings.HasPrefix(f[i], "sk-") {
				_, err := base64.StdEncoding.DecodeString(f[i+1])
				ok = err == nil
			}
		}
		if !ok {
			return "неверный ключ сервера SSH (host key)"
		}
	}
	return ""
}

// ---------- xhttp ----------

// Поля транспорта xhttp, которые знает ядро: незнакомое поле или не тот тип оно считает ошибкой конфига.
var xhttpFields = map[string]string{
	"headers": "headers", "domain_strategy": "string", "x_padding_bytes": "range", "no_grpc_header": "bool", "no_sse_header": "bool",
	"sc_max_each_post_bytes": "range", "sc_min_posts_interval_ms": "range", "sc_max_buffered_posts": "int", "sc_stream_up_server_secs": "range",
	"server_max_header_bytes": "int", "trusted_x_forwarded_for": "list", "xmux": "xmux", "x_padding_obfs_mode": "bool", "x_padding_key": "string",
	"x_padding_header": "string", "x_padding_placement": "string", "x_padding_method": "string", "uplink_http_method": "string",
	"session_placement": "string", "session_key": "string", "seq_placement": "string", "seq_key": "string", "uplink_data_placement": "string",
	"uplink_data_key": "string", "uplink_chunk_size": "range", "session_id_table": "string", "session_id_length": "range", "download": "object",
}

var xmuxFields = map[string]string{
	"max_concurrency": "range", "max_connections": "range", "c_max_reuse_times": "range",
	"h_max_request_times": "range", "h_max_reusable_secs": "range", "h_keep_alive_period": "int",
}

// rangeOf понимает 5, "5", "5-10" и {"from":5,"to":10}.
func rangeOf(v any) (from, to int, ok bool) {
	num := func(x any) (int, bool) {
		switch t := x.(type) {
		case float64:
			return int(t), t == float64(int32(t))
		case string:
			i, err := strconv.ParseInt(strings.TrimSpace(t), 10, 32)
			return int(i), err == nil
		}
		return 0, false
	}
	switch t := v.(type) {
	case map[string]any:
		from, ok = num(t["from"])
		to, ok2 := num(t["to"])
		return from, to, ok && ok2
	case string:
		if a, b, cut := strings.Cut(t, "-"); cut && a != "" {
			from, ok = num(a)
			to, ok2 := num(b)
			return from, to, ok && ok2
		}
	}
	from, ok = num(v)
	return from, from, ok
}

func cleanFields(in map[string]any, fields map[string]string) map[string]any {
	out := map[string]any{}
	for k, v := range in {
		switch fields[k] {
		case "string":
			if s, ok := v.(string); ok {
				out[k] = s
			}
		case "bool":
			switch b := v.(type) {
			case bool:
				out[k] = b
			case string:
				if p, err := strconv.ParseBool(b); err == nil {
					out[k] = p
				}
			}
		case "int":
			if i, _, ok := rangeOf(v); ok {
				out[k] = i
			}
		case "range":
			if _, _, ok := rangeOf(v); ok {
				out[k] = v // запись «5-10», 5 или {"from","to"} ядро понимает само
			}
		case "list", "object":
			if v != nil {
				out[k] = v
			}
		case "headers":
			if h, ok := v.(map[string]any); ok {
				clean := map[string]any{}
				for hk, hv := range h {
					if s, ok := hv.(string); ok && !strings.EqualFold(hk, "host") {
						clean[hk] = s
					}
				}
				if len(clean) > 0 {
					out[k] = clean
				}
			}
		case "xmux":
			if x, ok := v.(map[string]any); ok {
				out[k] = cleanFields(x, xmuxFields)
			}
		}
	}
	return out
}

func cleanXHTTP(raw json.RawMessage) json.RawMessage {
	var in map[string]any
	if json.Unmarshal(raw, &in) != nil {
		return nil
	}
	out := cleanFields(in, xhttpFields)
	if a, b, ok := rangeOf(out["x_padding_bytes"]); ok && (a <= 0 || b <= 0) {
		delete(out, "x_padding_bytes") // отключить набивку ядро не даёт
	}
	if x, ok := out["xmux"].(map[string]any); ok {
		_, conns, _ := rangeOf(x["max_connections"])
		if _, conc, _ := rangeOf(x["max_concurrency"]); conns > 0 && conc > 0 {
			delete(x, "max_concurrency") // вместе их задать нельзя
		}
	}
	if len(out) == 0 {
		return nil
	}
	b, _ := json.Marshal(out)
	return b
}

func xhttpProblem(mode string, raw json.RawMessage) string {
	if !set("", "auto", "packet-up", "stream-up", "stream-one")[mode] {
		return fmt.Sprintf("режим xhttp «%s» не поддерживается ядром", mode)
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	str := func(k string) string { s, _ := m[k].(string); return s }
	for _, c := range []struct {
		key     string
		allowed map[string]bool
	}{
		{"x_padding_placement", set("", "cookie", "header", "query", "queryInHeader")},
		{"x_padding_method", set("", "repeat-x", "tokenish")},
		{"uplink_data_placement", set("", "auto", "body", "cookie", "header")},
		{"session_placement", set("", "path", "cookie", "header", "query")},
		{"seq_placement", set("", "path", "cookie", "header", "query")},
	} {
		if v := str(c.key); !c.allowed[v] {
			return fmt.Sprintf("xhttp: значение %s «%s» не поддерживается ядром", c.key, v)
		}
	}
	if p := str("uplink_data_placement"); (p == "cookie" || p == "header") && mode != "packet-up" {
		return "xhttp: такое размещение данных не поддерживается вне режима packet-up"
	}
	if strings.EqualFold(str("uplink_http_method"), "GET") && mode != "packet-up" {
		return "xhttp: метод GET не поддерживается вне режима packet-up"
	}
	if str("session_id_table") != "" {
		if from, _, _ := rangeOf(m["session_id_length"]); from <= 0 {
			return "xhttp: вместе с session_id_table нужна session_id_length"
		}
	}
	if m["download"] != nil && mode == "stream-one" {
		return "xhttp: раздельная загрузка не поддерживается в режиме stream-one"
	}
	return ""
}

// NodeError — первая причина, по которой узел нельзя использовать (на amnezia-box, где есть все протоколы).
func NodeError(n Node) string {
	const name = "node-check"
	n.Name, n.Disabled = name, false
	prefix := "узел «" + name + "»: "
	for _, i := range (&Settings{Core: CoreAmnezia, Nodes: []Node{n}}).Validate() {
		if i.Level == "error" && strings.HasPrefix(i.Message, prefix) {
			return strings.TrimPrefix(i.Message, prefix)
		}
	}
	return ""
}
