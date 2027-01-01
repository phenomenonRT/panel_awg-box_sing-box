// Package model описывает единую модель настроек, из которой генерируются
// конфигурации amnezia-box (форк sing-box).
package model

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

const (
	CoreSingbox = "singbox"
	CoreAmnezia = "amnezia" // amnezia-box: форк sing-box с AmneziaWG
)

// IsSingbox — ядро понимает конфиг sing-box (sing-box и его форк amnezia-box).
func IsSingbox(core string) bool { return core == CoreSingbox || core == CoreAmnezia }

// Settings — все пользовательские настройки панели.
type Settings struct {
	Version   int    `json:"version"`
	Core      string `json:"core"`      // amnezia (amnezia-box); singbox оставлен для чтения старых настроек
	Autostart bool   `json:"autostart"` // запускать ядро вместе с панелью
	Update    Update `json:"update"`

	General       General        `json:"general"`
	Inbounds      Inbounds       `json:"inbounds"`
	Tun           Tun            `json:"tun"`
	Proxies       []ProxyServer  `json:"proxies,omitempty"` // дополнительные SOCKS/HTTP прокси на роутере
	Ifaces        []Iface        `json:"ifaces"`            // свои TUN-интерфейсы: весь трафик в них идёт в выбранный выход
	DNS           DNS            `json:"dns"`
	Nodes         []Node         `json:"nodes"`
	Subscriptions []Subscription `json:"subscriptions"`
	Groups        []Group        `json:"groups"`
	RuleSets      []RuleSet      `json:"rule_sets"`
	Rules         []Rule         `json:"rules"`
	Final         string         `json:"final"` // исходящий по умолчанию (имя группы/узла/direct)
	Firewall      Firewall       `json:"firewall"`

	Download Download `json:"download"`
	Recovery Recovery `json:"recovery"` // автовосстановление ядра и системного VPN
	Monitor  Monitor  `json:"monitor"`  // наблюдение за узлами: статистика и проверка передачи данных
	// ConnLimit — ограничение числа соединений с сервером.
	ConnLimit ConnLimit `json:"conn_limit"`

	// Произвольные добавки к итоговому конфигу (глубокое слияние).
	// Позволяют использовать любую возможность ядра, для которой нет полей в UI.
	OverrideSingbox map[string]any `json:"override_singbox,omitempty"`
}

type General struct {
	LogLevel         string `json:"log_level"` // debug|info|warn|error|none (none — без логов)
	DNSLog           bool   `json:"dns_log"`   // собирать журнал DNS-запросов из лога ядра (нужен уровень debug)
	AllowLAN         bool   `json:"allow_lan"` // слушать на 0.0.0.0
	BypassLAN        bool   `json:"bypass_lan"`
	Sniff            bool   `json:"sniff"`
	IPv6             bool   `json:"ipv6"`
	Controller       string `json:"controller"` // адрес Clash API, напр. 127.0.0.1:9090
	Secret           string `json:"secret"`
	ExternalUI       string `json:"external_ui"`       // каталог с дашбордом (zashboard/metacubexd)
	DefaultInterface string `json:"default_interface"` // привязка исходящих к WAN-интерфейсу
	UpdateVia        string `json:"update_via"`        // через какой исходящий качать rule-set'ы
	TCPFastOpen      bool   `json:"tcp_fast_open"`
	TCPConcurrent    bool   `json:"tcp_concurrent"`
	RuleSetsRAM      bool   `json:"rule_sets_ram,omitempty"` // хранить обновления текстовых наборов во временной памяти
	// MemLimitMB — «сколько памяти можно ядру», МБ: ядро запускается с GOMEMLIMIT, и сборщик мусора
	// старается держать потребление ниже предела. 0 — без ограничения. В конфиг sing-box не попадает.
	MemLimitMB int `json:"mem_limit_mb,omitempty"`
	// ShowProxies — показывать раздел «Прокси» в боковом меню.
	ShowProxies bool `json:"show_proxies,omitempty"`
}

// ProxyServer — прокси-сервер, который ядро поднимает для клиентов.
type ProxyServer struct {
	Name     string `json:"name"`
	Type     string `json:"type"` // mixed | socks | http
	Port     int    `json:"port"`
	LAN      bool   `json:"lan"` // слушать на 0.0.0.0, иначе только 127.0.0.1
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Outbound string `json:"outbound,omitempty"` // пусто — по общим правилам
	Disabled bool   `json:"disabled,omitempty"`
}

type Inbounds struct {
	MixedPort  int `json:"mixed_port"`
	RedirPort  int `json:"redir_port"`
	TProxyPort int `json:"tproxy_port"`
}

// Iface — дополнительный TUN-интерфейс. Всё, что роутер направит в него (ip route, ip rule, настройки
// политик маршрутизации), уходит в выбранный узел или группу; ядро само маршруты не меняет.
type Iface struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	MTU      int    `json:"mtu,omitempty"`
	Outbound string `json:"outbound"`
	// Sources — устройства или подсети LAN (IPv4), которых панель сама направит в этот интерфейс
	// (ip rule + отдельная таблица маршрутов). Пусто — маршрутизацию в интерфейс настраиваете вы.
	Sources  []string `json:"sources,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`
}

type Tun struct {
	Enabled      bool     `json:"enabled"`
	Name         string   `json:"name"`
	Address      string   `json:"address"`
	MTU          int      `json:"mtu"`
	Stack        string   `json:"stack"` // system|gvisor|mixed
	AutoRoute    bool     `json:"auto_route"`
	StrictRoute  bool     `json:"strict_route"`
	AutoRedirect bool     `json:"auto_redirect"`
	DNSHijack    bool     `json:"dns_hijack"`
	BlockIPv6    bool     `json:"block_ipv6,omitempty"` // пока работает ядро, IPv6 недостижим (TUN только IPv4)
	ExcludeCIDR  []string `json:"exclude_cidr,omitempty"`
}

type DNS struct {
	Enabled bool   `json:"enabled"`
	Listen  string `json:"listen"` // адрес, на котором ядро слушает DNS (для dnsmasq/редиректа)
	// ListenIfaces — интерфейсы, на адресах которых слушать DNS. Если заданы, из Listen берётся только порт,
	// а IP определяется при каждой сборке конфига (смена LAN-адреса не требует правки настроек).
	ListenIfaces []string `json:"listen_ifaces,omitempty"`
	// ListenAddrs — вычисленные адреса host:port для генератора; на диск не сохраняется.
	ListenAddrs  []string `json:"-"`
	Mode         string   `json:"mode"`   // normal | fakeip
	Remote       string   `json:"remote"` // https://1.1.1.1/dns-query
	RemoteDetour string   `json:"remote_detour"`
	Local        string   `json:"local"`        // 77.88.8.8
	LocalDetour  string   `json:"local_detour"` // выход для Local DNS; пусто — напрямую
	Bootstrap    string   `json:"bootstrap"`    // IP для разрешения имён DoH/DoT серверов
	FakeIPRange  string   `json:"fakeip_range"`
	Final        string   `json:"final"` // remote | local
	Rules        []Rule   `json:"rules,omitempty"`
	// Hosts — локальные домены: имя → IP-адреса, которые ядро отдаёт само, не обращаясь к DNS-серверам.
	Hosts []LocalDomain `json:"hosts,omitempty"`
}

// LocalDomain — локальное имя с привязкой к IP-адресам (как запись в /etc/hosts, но на уровне DNS ядра).
type LocalDomain struct {
	Name       string   `json:"name"`
	IPs        []string `json:"ips"`
	Subdomains bool     `json:"subdomains,omitempty"` // отвечать и для всех поддоменов (*.name)
	Disabled   bool     `json:"disabled,omitempty"`
	Note       string   `json:"note,omitempty"`
}

// Node — один исходящий узел (прокси или VPN).
type Node struct {
	Name string `json:"name"`
	Type string `json:"type"` // vless vmess trojan shadowsocks hysteria2 tuic wireguard mieru hysteria ssh snell anytls socks http

	Server string `json:"server"`
	Port   int    `json:"port"`

	UUID     string `json:"uuid,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Method   string `json:"method,omitempty"`   // shadowsocks cipher / vmess security
	Flow     string `json:"flow,omitempty"`     // xtls-rprx-vision
	AlterID  int    `json:"alter_id,omitempty"` // vmess

	Network     string `json:"network,omitempty"` // tcp ws grpc h2 httpupgrade quic xhttp (xhttp — только amnezia-box)
	Path        string `json:"path,omitempty"`
	Host        string `json:"host,omitempty"`
	ServiceName string `json:"service_name,omitempty"`

	XHTTPMode  string          `json:"xhttp_mode,omitempty"`  // auto packet-up stream-up stream-one
	XHTTPExtra json.RawMessage `json:"xhttp_extra,omitempty"` // остальные поля транспорта xhttp в формате ядра

	// mieru (только amnezia-box); логин и пароль — Username, Password
	MieruTransport string   `json:"mieru_transport,omitempty"` // TCP | UDP
	ServerPorts    []string `json:"server_ports,omitempty"`    // диапазоны «2000-2010» вместо или вдобавок к Port
	Multiplexing   string   `json:"multiplexing,omitempty"`
	TrafficPattern string   `json:"traffic_pattern,omitempty"`

	// shadowsocks: плагин SIP003
	Plugin     string `json:"plugin,omitempty"` // obfs-local | v2ray-plugin
	PluginOpts string `json:"plugin_opts,omitempty"`

	// ssh: Username, Password и/или PrivateKey
	HostKey []string `json:"host_key,omitempty"`
	// snell (только amnezia-box): PSK — Password, обфускация — Obfs и Host
	SnellVersion int    `json:"snell_version,omitempty"` // 4 | 6
	SnellUserKey string `json:"snell_userkey,omitempty"`
	SnellMode    string `json:"snell_mode,omitempty"` // только версия 6

	TLS         bool     `json:"tls,omitempty"`
	SNI         string   `json:"sni,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Insecure    bool     `json:"insecure,omitempty"`
	Reality     bool     `json:"reality,omitempty"`
	PublicKey   string   `json:"public_key,omitempty"` // reality
	ShortID     string   `json:"short_id,omitempty"`

	UDP bool `json:"udp,omitempty"`

	// hysteria2 / tuic
	UpMbps       int    `json:"up_mbps,omitempty"`
	DownMbps     int    `json:"down_mbps,omitempty"`
	Obfs         string `json:"obfs,omitempty"`
	ObfsPassword string `json:"obfs_password,omitempty"`
	Congestion   string `json:"congestion,omitempty"`
	UDPRelayMode string `json:"udp_relay_mode,omitempty"`

	// wireguard
	PrivateKey    string   `json:"private_key,omitempty"`
	PeerPublicKey string   `json:"peer_public_key,omitempty"`
	PreSharedKey  string   `json:"pre_shared_key,omitempty"`
	Addresses     []string `json:"addresses,omitempty"`
	AllowedIPs    []string `json:"allowed_ips,omitempty"`
	Reserved      []int    `json:"reserved,omitempty"`
	MTU           int      `json:"mtu,omitempty"`
	Keepalive     string   `json:"keepalive,omitempty"` // AWG: persistent_keepalive_interval, число или диапазон «25-27»; пусто = 25
	System        bool     `json:"system,omitempty"`    // sing-box: создать системный интерфейс wg

	AWG *AWG `json:"awg,omitempty"` // параметры AmneziaWG (тип узла awg, только ядро amnezia-box)

	Detour        string `json:"detour,omitempty"`         // цепочка через другой узел
	BindInterface string `json:"bind_interface,omitempty"` // выход через конкретный WAN
	Disabled      bool   `json:"disabled,omitempty"`
	// Offline — заглушка: узел подписки в ОЗУ известен по имени, но подписка ещё не скачана после запуска. Такой узел
	// всегда выключен, на флеш-память не пишется и заменяется настоящим, когда подписка загрузится.
	Offline bool `json:"offline,omitempty"`
}

// AWG — параметры обфускации AmneziaWG. Нулевые значения не передаются ядру.
type AWG struct {
	Jc   int    `json:"jc,omitempty"`
	Jmin int    `json:"jmin,omitempty"`
	Jmax int    `json:"jmax,omitempty"`
	S1   int    `json:"s1,omitempty"`
	S2   int    `json:"s2,omitempty"`
	S3   int    `json:"s3,omitempty"`
	S4   int    `json:"s4,omitempty"`
	H1   string `json:"h1,omitempty"` // число или диапазон «a-b»
	H2   string `json:"h2,omitempty"`
	H3   string `json:"h3,omitempty"`
	H4   string `json:"h4,omitempty"`
	I1   string `json:"i1,omitempty"`
	I2   string `json:"i2,omitempty"`
	I3   string `json:"i3,omitempty"`
	I4   string `json:"i4,omitempty"`
	I5   string `json:"i5,omitempty"`

	// AmneziaWG 3.0 и тонкая настройка рукопожатия. Строки передаются ядру как есть
	// (там бывают диапазоны «25-27»), пустые не передаются.
	HeaderProtectionKey  string `json:"header_protection_key,omitempty"`
	ContentPadding       string `json:"content_padding_addition,omitempty"`
	DisableCookies       bool   `json:"disable_cookies,omitempty"`
	RandomTrailers       bool   `json:"random_trailers,omitempty"`
	KeepaliveTimeout     string `json:"keepalive_timeout,omitempty"`
	MaxHandshakeAttempts string `json:"max_handshake_attempts,omitempty"`
	RejectAfterTime      string `json:"reject_after_time,omitempty"`
	RekeyAfterTime       string `json:"rekey_after_time,omitempty"`
	RekeyTimeout         string `json:"rekey_timeout,omitempty"`
}

// Group — группа узлов.
type Group struct {
	Name                         string   `json:"name"`
	Type                         string   `json:"type"` // selector | urltest | urltest_stable | fallback | failover | failover_reserve | loadbalance
	Members                      []string `json:"members"`
	Default                      string   `json:"default,omitempty"` // исходный участник selector
	URL                          string   `json:"url,omitempty"`
	Interval                     int      `json:"interval,omitempty"` // секунды
	Tolerance                    int      `json:"tolerance,omitempty"`
	IdleTimeout                  int      `json:"idle_timeout,omitempty"` // секунды без активности до паузы проверок
	InterruptExistingConnections bool     `json:"interrupt_existing_connections,omitempty"`
	// Timeout — сколько ждать ответа при проверке задержки из панели, мс (0 = 10 с).
	// В конфиг ядра не попадает: у urltest такого параметра нет, фоновая проверка ядра ждёт 15 с.
	Timeout int `json:"timeout,omitempty"`
	// Настройки слежения групп «быстрый до сбоя»; в конфиг ядра не попадают.
	Watch        string `json:"watch,omitempty"`         // за кем следить: "" — за всеми, reserve — текущий и запасные, current — только текущий
	Spares       int    `json:"spares,omitempty"`        // сколько запасных держать (0 = 1)
	SpareMinutes int    `json:"spare_minutes,omitempty"` // как часто проверять запасные (0 = 10)
	Fails        int    `json:"fails,omitempty"`         // неудачных проверок подряд до переключения (0 = 2)
}

// Значения Group.Watch.
const (
	WatchReserve = "reserve"
	WatchCurrent = "current"
)

// Panel — узел в группе выбирает панель, а не ядро.
func (g Group) Panel() bool { return g.Type == "failover" || g.Type == "failover_reserve" }

// Narrow — группа следит не за всеми своими узлами.
func (g Group) Narrow() bool {
	return g.Panel() && (g.Watch == WatchReserve || g.Watch == WatchCurrent)
}

// Subscription — сохранённая URL-подписка и имена узлов, загруженных из неё.
type Subscription struct {
	URL   string             `json:"url"`
	Nodes []SubscriptionNode `json:"nodes"`
	// UserAgent — каким заголовком запрашивать подписку; пусто — заголовок панели по умолчанию.
	UserAgent string `json:"user_agent,omitempty"`
	// Group — имя группы, в которой собраны все узлы подписки; пусто — подписка без группы.
	Group string `json:"group,omitempty"`
	// Filter — какие узлы брать из подписки при обновлении; nil — все.
	Filter *ImportFilter `json:"filter,omitempty"`
	// RAM — узлы подписки живут только в оперативной памяти: на флеш-память не пишутся ни они, ни сгенерированный
	// конфиг ядра. Панель сама скачивает подписку при запуске (и по расписанию), а между перезапусками панели
	// держит копию во временном каталоге. На флеш-памяти остаются адрес, фильтр и имена узлов.
	RAM bool `json:"ram,omitempty"`
}

// ImportFilter — отбор узлов при импорте; пустое поле не ограничивает. Применяется в интерфейсе.
type ImportFilter struct {
	Types    []string `json:"types,omitempty"`
	Networks []string `json:"networks,omitempty"`
	// Security — что внутри протокола: reality, reality-vision, tls, tls-vision, none, ss:<шифр>.
	Security []string `json:"security,omitempty"`
	Ports    string   `json:"ports,omitempty"` // «443, 8000-9000»
	Name     string   `json:"name,omitempty"`  // части имени через запятую: подойдёт любая
	// Exclude — части имени через запятую: узел, в имени которого есть любая из них, не берётся.
	Exclude string `json:"exclude,omitempty"`
}

// SubscriptionNode связывает имя узла из подписки с именем в настройках панели.
type SubscriptionNode struct {
	SourceName string `json:"source_name"`
	NodeName   string `json:"node_name"`
}

// Допустимый таймаут проверки задержки из панели, мс. Clash-API ядра принимает timeout не больше
// 32767 мс: при большем оно отвечает «400 Bad Request», и узел показывается как «сбой» без проверки.
// Предел панели ниже лимита ядра с запасом.
const (
	DelayTimeoutMin            = 1000
	DelayTimeoutMax            = 30000
	DelayTimeoutDefault        = 10000
	GroupIdleTimeoutMinSec     = 60
	GroupIdleTimeoutMaxSec     = 604800
	GroupIdleTimeoutDefaultSec = 1800
)

// Допустимое ограничение памяти ядра (GOMEMLIMIT), МБ. 0 — не ограничивать.
const (
	MemLimitMinMB = 32
	MemLimitMaxMB = 4096
)

// Допустимые значения автовосстановления: порог серии неудачных рукопожатий и число перезапусков
// подряд (защита от бесконечного цикла перезапусков).
const (
	RecoveryFailsMin                = 2
	RecoveryFailsMax                = 100
	RecoveryRestartsMin             = 1
	RecoveryRestartsMax             = 10
	RecoveryIfaceIntervalMinSec     = 5
	RecoveryIfaceIntervalMaxSec     = 600
	RecoveryIfaceIntervalDefaultSec = 15
)

// RuleSet — удалённый набор правил.
type RuleSet struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	Format    string `json:"format"`             // srs | json | text (обычный список доменов)
	Interval  int    `json:"interval,omitempty"` // секунды
	AddedAt   int64  `json:"added_at,omitempty"` // Unix-время в миллисекундах, когда набор добавили в панели
	LocalPath string `json:"-"`                  // локальный путь набора для активной конфигурации; задаёт Supervisor
}

// Rule — правило маршрутизации (или DNS-правило).
type Rule struct {
	Type     string   `json:"type"`
	Values   []string `json:"values,omitempty"`
	Outbound string   `json:"outbound"` // группа/узел, direct, block; для DNS: local|remote|block
	Note     string   `json:"note,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`
}

type Firewall struct {
	Mode        string   `json:"mode"`         // off | redirect | tproxy
	LANIfaces   []string `json:"lan_ifaces"`   // br-lan / br0
	Include     []string `json:"include"`      // проксировать только эти IP/подсети
	Exclude     []string `json:"exclude"`      // не проксировать эти IP/подсети
	DNSRedirect bool     `json:"dns_redirect"` // перехватывать чужой DNS (53) на ядро
	BypassDst   []string `json:"bypass_dst"`   // дополнительные адреса назначения в обход
	Backend     string   `json:"backend"`      // auto | nft | iptables
	FwMark      int      `json:"fwmark"`       // метка для tproxy
	RouteTable  int      `json:"route_table"`  // таблица маршрутизации для tproxy
}

// Update — настройки обновления самой панели.
type Update struct {
	Auto bool `json:"auto"` // автоматически ставить новые версии (по умолчанию выключено)
	// SubsHours — как часто заново скачивать подписки, работающие в ОЗУ, часов. 0 — только при запуске панели.
	SubsHours int `json:"subs_hours,omitempty"`
	// SubsAutoHours — как часто сама проверять обычные подписки (не в ОЗУ), часов. 0 — не проверять (по умолчанию).
	SubsAutoHours int `json:"subs_auto_hours,omitempty"`
	// SubsAutoWrite — если подписка изменилась (хотя бы один ключ), перезаписать узлы в сохранённых настройках.
	// Без этого панель только сообщает об изменении в журнале.
	SubsAutoWrite bool `json:"subs_auto_write,omitempty"`
}

// Recovery — автовосстановление: перезапуск ядра при сбое рукопожатий AmneziaWG и переподключение
// системного VPN-интерфейса, если он пропал или перестал проходить проверку доступности.
type Recovery struct {
	Enabled                   bool `json:"enabled"`                      // следить за рукопожатиями и перезапускать ядро
	FailThreshold             int  `json:"fail_threshold"`               // сколько подряд неудачных рукопожатий считать сбоем
	MaxRestarts               int  `json:"max_restarts"`                 // сколько попыток восстановления подряд делать, прежде чем сдаться
	InterfaceRestartEnabled   bool `json:"interface_restart_enabled"`    // переподключать системный VPN при сбое интерфейса или ping
	InterfaceCheckIntervalSec int  `json:"interface_check_interval_sec"` // интервал проверки системного VPN, секунды
}

type Download struct {
	Mirror      string   `json:"mirror,omitempty"`  // старое поле: одно зеркало; при загрузке настроек переносится в Mirrors
	Mirrors     []string `json:"mirrors,omitempty"` // зеркала GitHub (префиксы вида https://ghfast.top/): перебираются по порядку, затем прямой доступ
	Proxy       string   `json:"proxy"`             // http(s)://host:port для загрузок
	SingboxPath string   `json:"singbox_path"`      // свой бинарник
	AmneziaPath string   `json:"amnezia_path"`
	BinDir      string   `json:"bin_dir"`   // куда устанавливать ядра
	Via         string   `json:"via"`       // откуда качать: direct, proxy, core, iface
	Interface   string   `json:"interface"` // Linux-интерфейс для via=iface
	CorePort    int      `json:"-"`         // mixed-порт ядра для via=core (заполняется при Normalize)

	// AllowUnverified разрешает ставить файл со стороннего зеркала, когда GitHub не сообщил его контрольную сумму.
	// По умолчанию такие файлы качаются только напрямую с GitHub: зеркало могло бы подменить файл, который панель запускает от root.
	AllowUnverified bool `json:"allow_unverified,omitempty"`
}

// Способы загрузки обновлений и компонентов.
const (
	ViaDirect = "direct" // напрямую (с зеркалами, если они заданы)
	ViaProxy  = "proxy"  // через HTTP-прокси из настроек
	ViaCore   = "core"   // через mixed-порт ядра: маршрут выбирают правила маршрутизации
	ViaIface  = "iface"  // через выбранный сетевой интерфейс
)

// SettingsVersion — версия формата настроек; настройки старой версии один раз правит Migrate.
const SettingsVersion = 2

// Migrate переводит настройки прежней версии на текущую и возвращает названия групп, у которых изменился интервал.
//
// Версия 1 → 2: у групп «быстрый до сбоя» интервал 3 мин почти всегда остался от прежнего режима (при смене режима
// он не сбрасывался), хотя по умолчанию там 30 с. Правится один раз: выбранные потом вручную 3 мин не трогаются.
func (s *Settings) Migrate() []string {
	if s.Version >= SettingsVersion {
		return nil
	}
	var changed []string
	for i := range s.Groups {
		g := &s.Groups[i]
		if (g.Type == "failover" || g.Type == "failover_reserve") && g.Interval == 180 {
			g.Interval = 30
			changed = append(changed, g.Name)
		}
	}
	s.Version = SettingsVersion
	return changed
}

// Default возвращает настройки «из коробки».
func Default() *Settings {
	return &Settings{
		Version: SettingsVersion,
		Core:    CoreAmnezia,
		General: General{
			LogLevel: "warn", AllowLAN: true, BypassLAN: true, Sniff: true,
			Controller: "127.0.0.1:9090", UpdateVia: "direct", TCPConcurrent: true,
		},
		Inbounds: Inbounds{MixedPort: 7890, RedirPort: 7892, TProxyPort: 7893},
		Tun: Tun{Name: "tun0", Address: "172.19.0.1/30", MTU: 1500, Stack: "mixed",
			AutoRoute: true, AutoRedirect: false, DNSHijack: true},
		DNS: DNS{Enabled: true, Listen: "127.0.0.1:1053", Mode: "normal",
			Remote: "https://1.1.1.1/dns-query", Local: "77.88.8.8", Bootstrap: "77.88.8.8",
			FakeIPRange: "198.18.0.0/15", Final: "remote"},
		Final:    "direct",
		Recovery: Recovery{FailThreshold: 5, MaxRestarts: 3, InterfaceCheckIntervalSec: RecoveryIfaceIntervalDefaultSec},
		Firewall: Firewall{Mode: "off", Backend: "auto", FwMark: 1, RouteTable: 100,
			LANIfaces: []string{}, Include: []string{}, Exclude: []string{}, BypassDst: []string{}},
		Nodes: []Node{}, Subscriptions: []Subscription{}, Groups: []Group{}, RuleSets: []RuleSet{}, Rules: []Rule{},
	}
}

// clampCheckTimeout приводит таймаут проверки задержки (группы или узла) к допустимому диапазону.
// До 0.1.68 панель позволяла задавать до 60 с, но ядро такие запросы отклоняет («400 Bad Request»),
// и все узлы показывались как «сбой». Старые значения приводим к рабочим при загрузке и сохранении,
// иначе проверка настроек блокировала бы сборку конфига после обновления панели.
func clampCheckTimeout(ms int) int {
	switch {
	case ms > DelayTimeoutMax:
		return DelayTimeoutMax
	case ms > 0 && ms < DelayTimeoutMin:
		return DelayTimeoutMin
	}
	return ms
}

// Normalize подставляет значения по умолчанию в пустые поля (после загрузки JSON).
func (s *Settings) Normalize() {
	s.Migrate()
	d := Default()
	if s.Core != CoreAmnezia { // другие ядра убраны из проекта
		s.Core = d.Core
	}
	if s.General.LogLevel == "" {
		s.General.LogLevel = d.General.LogLevel
	}
	if s.General.Controller == "" {
		s.General.Controller = d.General.Controller
	}
	if s.General.UpdateVia == "" {
		s.General.UpdateVia = "direct"
	}
	if s.Inbounds.MixedPort == 0 && s.Inbounds.RedirPort == 0 && s.Inbounds.TProxyPort == 0 {
		s.Inbounds = d.Inbounds
	}
	if s.Tun.Name == "" {
		s.Tun.Name = d.Tun.Name
	}
	if s.Tun.Address == "" {
		s.Tun.Address = d.Tun.Address
	}
	if s.Tun.Stack == "" {
		s.Tun.Stack = d.Tun.Stack
	}
	if s.Tun.MTU == 0 {
		s.Tun.MTU = d.Tun.MTU
	}
	if s.DNS.Mode == "" {
		s.DNS.Mode = "normal"
	}
	if s.DNS.Listen == "" {
		s.DNS.Listen = d.DNS.Listen
	}
	if s.DNS.Remote == "" {
		s.DNS.Remote = d.DNS.Remote
	}
	if s.DNS.Local == "" {
		s.DNS.Local = d.DNS.Local
	}
	if s.DNS.FakeIPRange == "" {
		s.DNS.FakeIPRange = d.DNS.FakeIPRange
	}
	if s.DNS.Final == "" {
		s.DNS.Final = "remote"
	}
	s.DNS.Hosts = normalizeHosts(s.DNS.Hosts)
	if s.Final == "" {
		s.Final = "direct"
	}
	if s.Recovery.FailThreshold == 0 {
		s.Recovery.FailThreshold = d.Recovery.FailThreshold
	}
	switch {
	case s.Recovery.FailThreshold < RecoveryFailsMin:
		s.Recovery.FailThreshold = RecoveryFailsMin
	case s.Recovery.FailThreshold > RecoveryFailsMax:
		s.Recovery.FailThreshold = RecoveryFailsMax
	}
	if s.Recovery.MaxRestarts == 0 {
		s.Recovery.MaxRestarts = d.Recovery.MaxRestarts
	}
	switch {
	case s.Recovery.MaxRestarts < RecoveryRestartsMin:
		s.Recovery.MaxRestarts = RecoveryRestartsMin
	case s.Recovery.MaxRestarts > RecoveryRestartsMax:
		s.Recovery.MaxRestarts = RecoveryRestartsMax
	}
	if s.Recovery.InterfaceCheckIntervalSec == 0 {
		s.Recovery.InterfaceCheckIntervalSec = d.Recovery.InterfaceCheckIntervalSec
	}
	switch {
	case s.Recovery.InterfaceCheckIntervalSec < RecoveryIfaceIntervalMinSec:
		s.Recovery.InterfaceCheckIntervalSec = RecoveryIfaceIntervalMinSec
	case s.Recovery.InterfaceCheckIntervalSec > RecoveryIfaceIntervalMaxSec:
		s.Recovery.InterfaceCheckIntervalSec = RecoveryIfaceIntervalMaxSec
	}
	if s.Subscriptions == nil {
		s.Subscriptions = []Subscription{}
	}
	for i := range s.Subscriptions {
		if s.Subscriptions[i].Nodes == nil {
			s.Subscriptions[i].Nodes = []SubscriptionNode{}
		}
	}
	if s.Firewall.Mode == "" {
		s.Firewall.Mode = "off"
	}
	if s.Firewall.Backend == "" {
		s.Firewall.Backend = "auto"
	}
	if s.Firewall.FwMark == 0 {
		s.Firewall.FwMark = 1
	}
	if s.Firewall.RouteTable == 0 {
		s.Firewall.RouteTable = 100
	}
	if s.Nodes == nil {
		s.Nodes = []Node{}
	}
	if s.Groups == nil {
		s.Groups = []Group{}
	}
	if s.RuleSets == nil {
		s.RuleSets = []RuleSet{}
	}
	// в SagerNet/sing-geoip есть только коды стран; наборы-категории
	// (geoip-telegram, geoip-private…) там дают 404 — переносим на MetaCubeX
	const sagerGeoIP = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-"
	for i := range s.RuleSets {
		u := s.RuleSets[i].URL
		if strings.HasPrefix(u, sagerGeoIP) && strings.HasSuffix(u, ".srs") {
			code := strings.TrimSuffix(strings.TrimPrefix(u, sagerGeoIP), ".srs")
			if len(code) != 2 {
				s.RuleSets[i].URL = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/" + code + ".srs"
			}
		}
	}
	if s.Rules == nil {
		s.Rules = []Rule{}
	}
	if s.Firewall.LANIfaces == nil {
		s.Firewall.LANIfaces = []string{}
	}
	if s.Firewall.Include == nil {
		s.Firewall.Include = []string{}
	}
	if s.Firewall.Exclude == nil {
		s.Firewall.Exclude = []string{}
	}
	if s.Firewall.BypassDst == nil {
		s.Firewall.BypassDst = []string{}
	}
	// одно зеркало из старых настроек переезжает в список
	var ms []string
	seenM := map[string]bool{}
	for _, m := range append([]string{s.Download.Mirror}, s.Download.Mirrors...) {
		m = strings.TrimRight(strings.TrimSpace(m), "/")
		if m != "" && !seenM[strings.ToLower(m)] {
			seenM[strings.ToLower(m)] = true
			ms = append(ms, m)
		}
	}
	s.Download.Mirror, s.Download.Mirrors = "", ms
	switch s.Download.Via {
	case ViaDirect, ViaProxy, ViaCore, ViaIface:
	default: // старые настройки: прокси, если он задан, иначе напрямую
		s.Download.Via = ViaDirect
		if strings.TrimSpace(s.Download.Proxy) != "" {
			s.Download.Via = ViaProxy
		}
	}
	s.Download.Interface = strings.TrimSpace(s.Download.Interface)
	s.Download.CorePort = s.Inbounds.MixedPort
	// ASN-источник переехал на другой адрес: сохранённые наборы переводим на новый
	for i := range s.RuleSets {
		u := s.RuleSets[i].URL
		u = strings.Replace(u, "https://asn.web2core.workers.dev/", "https://sw.ext.io/asw/", 1)
		if strings.HasPrefix(u, "https://sw.ext.io/AS") { // адрес без /asw/ (версия 0.1.92) — неверный
			u = "https://sw.ext.io/asw/" + strings.TrimPrefix(u, "https://sw.ext.io/")
		}
		s.RuleSets[i].URL = u
	}
	for i := range s.Groups {
		g := &s.Groups[i]
		if g.Type == "" {
			g.Type = "selector"
		}
		if g.Type != "selector" {
			if g.URL == "" {
				g.URL = "https://www.gstatic.com/generate_204"
			}
			if g.Interval == 0 && (g.Type == "failover" || g.Type == "failover_reserve") {
				g.Interval = 30 // проверяется только текущий узел, поэтому можно часто
			}
			if g.Interval == 0 {
				g.Interval = 180
			}
			if g.IdleTimeout == 0 {
				g.IdleTimeout = GroupIdleTimeoutDefaultSec
			}
			switch {
			case g.IdleTimeout < GroupIdleTimeoutMinSec:
				g.IdleTimeout = GroupIdleTimeoutMinSec
			case g.IdleTimeout > GroupIdleTimeoutMaxSec:
				g.IdleTimeout = GroupIdleTimeoutMaxSec
			}
		}
		if g.Type == "urltest_stable" && g.Tolerance == 0 {
			g.Tolerance = 500
		}
		g.Timeout = clampCheckTimeout(g.Timeout)
	}
}

// Issue — замечание к настройкам.
type Issue struct {
	Level   string `json:"level"` // error | warn
	Message string `json:"message"`
}

var reserved = map[string]bool{"direct": true, "block": true, "DIRECT": true, "REJECT": true, "PASS": true, "GLOBAL": true}
var badNameChars = regexp.MustCompile(`[,\n\r"]`)

// ifaceNameRe — допустимое имя сетевого интерфейса (как в firewall.ifaceRe): такие имена безопасно
// подставлять в скрипты правил и в конфиг ядра. Символы вроде «;» или «$» в них невозможны.
var ifaceNameRe = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,15}$`)

// SupportedNodeTypes — типы узлов, которые умеет собирать панель.
var SupportedNodeTypes = []string{"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "wireguard", "awg", "mieru", "hysteria", "ssh", "snell", "anytls", "socks", "http", "iface"}

// Validate проверяет настройки и возвращает список замечаний.
func (s *Settings) Validate() []Issue {
	var out []Issue
	add := func(level, f string, a ...any) { out = append(out, Issue{level, fmt.Sprintf(f, a...)}) }

	names := map[string]string{}
	register := func(kind, name string) {
		switch {
		case name == "":
			add("error", "%s без имени", kind)
		case reserved[name]:
			add("error", "%s: имя «%s» зарезервировано", kind, name)
		case badNameChars.MatchString(name):
			add("error", "%s «%s»: в имени нельзя использовать запятую, кавычки и переводы строк", kind, name)
		case names[name] != "":
			add("error", "имя «%s» используется дважды (%s и %s)", name, names[name], kind)
		default:
			names[name] = kind
		}
	}

	for _, n := range s.Nodes {
		register("узел", n.Name)
		if n.Disabled {
			continue
		}
		ok := false
		for _, t := range SupportedNodeTypes {
			if n.Type == t {
				ok = true
			}
		}
		if !ok {
			add("error", "узел «%s»: неизвестный тип «%s»", n.Name, n.Type)
			continue
		}
		if n.Type == "iface" {
			switch {
			case n.BindInterface == "":
				add("error", "узел «%s»: выберите системный интерфейс VPN (например, sstp-vpn0)", n.Name)
			case !ifaceNameRe.MatchString(n.BindInterface):
				add("error", "узел «%s»: «%s» не похоже на имя интерфейса — до 15 символов: латинские буквы, цифры, «.», «_», «-», «+»", n.Name, n.BindInterface)
			}
		} else if n.Server == "" || n.Port < 0 || n.Port > 65535 || (n.Port == 0 && !(n.Type == "mieru" && len(n.ServerPorts) > 0)) {
			add("error", "узел «%s»: укажите сервер и порт (1–65535)", n.Name)
		}
		if n.Network == "xhttp" && s.Core != CoreAmnezia {
			add("error", "узел «%s»: транспорт xhttp работает только на ядре amnezia-box", n.Name)
		}
		switch n.Type {
		case "hysteria":
			if n.UpMbps <= 0 || n.DownMbps <= 0 {
				add("error", "узел «%s»: для Hysteria укажите скорость вверх и вниз", n.Name)
			}
		case "ssh":
			if n.Username == "" || (n.Password == "" && n.PrivateKey == "") {
				add("error", "узел «%s»: нужны логин и пароль или приватный ключ", n.Name)
			}
		case "snell":
			if s.Core != CoreAmnezia {
				add("error", "узел «%s»: Snell работает только на ядре amnezia-box", n.Name)
			}
			if n.Password == "" {
				add("error", "узел «%s»: нужен пароль", n.Name)
			}
			if n.SnellVersion != 4 && n.SnellVersion != 6 {
				add("error", "узел «%s»: версия Snell — 4 или 6", n.Name)
			}
		case "mieru":
			if s.Core != CoreAmnezia {
				add("error", "узел «%s»: mieru работает только на ядре amnezia-box", n.Name)
			}
			if n.Username == "" || n.Password == "" {
				add("error", "узел «%s»: нужны логин и пароль", n.Name)
			}
			if n.MieruTransport != "TCP" && n.MieruTransport != "UDP" {
				add("error", "узел «%s»: транспорт mieru — TCP или UDP", n.Name)
			}
		case "vless", "vmess":
			if n.UUID == "" {
				add("error", "узел «%s»: нужен UUID", n.Name)
			}
		case "trojan", "hysteria2", "anytls":
			if n.Password == "" {
				add("error", "узел «%s»: нужен пароль", n.Name)
			}
		case "shadowsocks":
			if n.Method == "" || n.Password == "" {
				add("error", "узел «%s»: нужны метод шифрования и пароль", n.Name)
			}
		case "tuic":
			if n.UUID == "" {
				add("error", "узел «%s»: нужен UUID", n.Name)
			}
		case "awg":
			if s.Core != CoreAmnezia {
				add("error", "узел «%s»: AmneziaWG работает только на ядре amnezia-box", n.Name)
			}
			if n.PrivateKey == "" || n.PeerPublicKey == "" || len(n.Addresses) == 0 {
				add("error", "узел «%s»: для AmneziaWG нужны приватный ключ, публичный ключ пира и адрес интерфейса", n.Name)
			}
		case "wireguard":
			if n.PrivateKey == "" || n.PeerPublicKey == "" || len(n.Addresses) == 0 {
				add("error", "узел «%s»: для WireGuard нужны приватный ключ, публичный ключ пира и адрес интерфейса", n.Name)
			}
		}
		if n.Reality && n.PublicKey == "" {
			add("error", "узел «%s»: для Reality нужен public key", n.Name)
		}
		if p := n.Normalized().CoreProblem(); p != "" {
			add("error", "узел «%s»: %s", n.Name, p)
		}
	}
	for _, g := range s.Groups {
		register("группа", g.Name)
	}
	for _, m := range s.Download.Mirrors {
		if u, err := url.Parse(strings.TrimSpace(m)); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("error", "зеркало GitHub «%s»: нужен адрес вида https://ghfast.top/", m)
		}
	}
	for _, r := range s.RuleSets {
		if r.Name == "" || r.URL == "" {
			add("error", "набор правил: нужны имя и URL")
		}
	}
	if s.General.MemLimitMB != 0 && (s.General.MemLimitMB < MemLimitMinMB || s.General.MemLimitMB > MemLimitMaxMB) {
		add("error", "ограничение памяти ядра должно быть от %d до %d МБ (0 — без ограничения)", MemLimitMinMB, MemLimitMaxMB)
	}

	if s.Firewall.Mode == "off" && !s.Tun.Enabled {
		add("warn", "прозрачный прокси выключен (режим брандмауэра «off», TUN выключен): трафик устройств сети не перехватывается, через ядро идут только приложения, настроенные на прокси роутера (порт %d)", s.Inbounds.MixedPort)
	}

	exists := func(n string) bool {
		if n == "direct" || n == "block" {
			return true
		}
		_, ok := names[n]
		return ok
	}
	if c := s.ConnLimit; c.Max < -1 || c.Max > 4 || c.Checks < 0 || c.Checks > DefaultParallelChecks {
		add("error", "соединения с серверами: ограничение и число одновременных проверок — от 1 до 4")
	}
	for _, g := range s.Groups {
		if len(g.Members) == 0 {
			add("error", "группа «%s» пуста", g.Name)
		}
		if g.Type != "selector" && g.IdleTimeout != 0 && (g.IdleTimeout < GroupIdleTimeoutMinSec || g.IdleTimeout > GroupIdleTimeoutMaxSec) {
			add("error", "группа «%s»: пауза проверок по бездействию должна быть от %d минуты до %d дней", g.Name, GroupIdleTimeoutMinSec/60, GroupIdleTimeoutMaxSec/(24*60*60))
		}
		if g.Timeout != 0 && (g.Timeout < DelayTimeoutMin || g.Timeout > DelayTimeoutMax) {
			add("error", "группа «%s»: таймаут проверки должен быть от %d до %d с", g.Name, DelayTimeoutMin/1000, DelayTimeoutMax/1000)
		}
		if g.Panel() {
			if g.Watch != "" && g.Watch != WatchReserve && g.Watch != WatchCurrent {
				add("error", "группа «%s»: неизвестный способ слежения «%s»", g.Name, g.Watch)
			}
			if g.Spares < 0 || g.Spares > 3 {
				add("error", "группа «%s»: запасных узлов может быть от 1 до 3", g.Name)
			}
			if g.SpareMinutes < 0 || g.SpareMinutes > 1440 {
				add("error", "группа «%s»: запасные проверяются раз в 1–1440 минут", g.Name)
			}
			if g.Fails < 0 || g.Fails > 5 {
				add("error", "группа «%s»: неудачных проверок до переключения может быть от 1 до 5", g.Name)
			}
		}
		defaultExists := g.Type != "selector" || g.Default == ""
		for _, m := range g.Members {
			if m == g.Default {
				defaultExists = true
			}
			if !exists(m) {
				add("error", "группа «%s»: нет узла или группы «%s»", g.Name, m)
			}
			if m == g.Name {
				add("error", "группа «%s» ссылается сама на себя", g.Name)
			}
		}
		if !defaultExists {
			add("error", "группа «%s»: узел по умолчанию «%s» не входит в группу", g.Name, g.Default)
		}
	}
	if cyc := groupCycle(s.Groups); cyc != "" {
		add("error", "циклическая ссылка между группами: %s", cyc)
	}
	for _, n := range s.Nodes {
		if n.Detour != "" && !exists(n.Detour) {
			add("error", "узел «%s»: цепочка через несуществующий «%s»", n.Name, n.Detour)
		}
	}
	seenIf := map[string]bool{}
	for _, f := range s.Ifaces {
		if f.Disabled {
			continue
		}
		switch {
		case f.Name == "" || !ifaceNameRe.MatchString(f.Name):
			add("error", "интерфейс «%s»: имя — до 15 символов: латинские буквы, цифры, «.», «_», «-», «+» (без пробелов и слэшей)", f.Name)
		case seenIf[f.Name] || (s.Tun.Enabled && f.Name == s.Tun.Name):
			add("error", "интерфейс «%s»: такое имя уже занято", f.Name)
		}
		seenIf[f.Name] = true
		if _, _, err := net.ParseCIDR(strings.TrimSpace(f.Address)); err != nil {
			add("error", "интерфейс «%s»: адрес должен быть в виде 172.20.0.1/30", f.Name)
		}
		for _, src := range f.Sources {
			src = strings.TrimSpace(src)
			if _, _, err := net.ParseCIDR(src); err != nil && net.ParseIP(src) == nil {
				add("error", "интерфейс «%s»: «%s» — не IP-адрес и не подсеть", f.Name, src)
			}
		}
		if !exists(f.Outbound) || f.Outbound == "" {
			add("error", "интерфейс «%s»: выход «%s» не существует — выберите узел или группу", f.Name, f.Outbound)
		}
	}
	if s.Firewall.Mode == "tproxy" {
		// панель сама занимает таблицы 210+N под «свои» интерфейсы и 300+N под узлы-интерфейсы: если
		// tproxy смотрит в занятую таблицу, помеченные пакеты уйдут не в «local dev lo», а в VPN,
		// и либо tproxy, либо маршрутизация этих интерфейсов молча сломается
		used := map[int]string{}
		for i, f := range s.Ifaces {
			if f.Disabled {
				continue
			}
			for _, src := range f.Sources {
				src = strings.TrimSpace(src)
				if ip := net.ParseIP(src); ip != nil && ip.To4() != nil {
					used[210+i] = "интерфейс «" + f.Name + "»"
					break
				}
				if _, nw, err := net.ParseCIDR(src); err == nil && nw.IP.To4() != nil {
					used[210+i] = "интерфейс «" + f.Name + "»"
					break
				}
			}
		}
		for _, n := range s.Nodes {
			if slot := s.IfaceNodeSlot(n.Name); slot >= 0 && ifaceNameRe.MatchString(n.BindInterface) {
				used[IfaceNodeTableBase+slot] = "узел «" + n.Name + "» (системный VPN-интерфейс)"
			}
		}
		if who := used[s.Firewall.RouteTable]; who != "" {
			add("error", "таблица маршрутизации %d для tproxy занята панелью (%s) — выберите другую (обычно 100)", s.Firewall.RouteTable, who)
		}
	}
	if !exists(s.Final) {
		add("error", "исходящий по умолчанию «%s» не существует", s.Final)
	}
	if s.General.UpdateVia != "" && !exists(s.General.UpdateVia) {
		add("warn", "«Скачивать наборы правил через» указывает на несуществующий «%s»", s.General.UpdateVia)
	}
	for i, r := range s.Rules {
		if r.Disabled {
			continue
		}
		if !exists(r.Outbound) {
			add("error", "правило №%d: исходящий «%s» не существует", i+1, r.Outbound)
		}
		if r.Type != "private" && len(r.Values) == 0 {
			add("error", "правило №%d (%s): нет значений", i+1, r.Type)
		}
	}
	for i, r := range s.DNS.Rules {
		if r.Disabled {
			continue
		}
		if r.Outbound != "local" && r.Outbound != "remote" && r.Outbound != "block" {
			add("error", "DNS-правило №%d: сервер должен быть local, remote или block", i+1)
		}
	}
	seenHost := map[string]bool{}
	for i, h := range s.DNS.Hosts {
		if h.Disabled {
			continue
		}
		switch {
		case !ValidHostname(h.Name):
			add("error", "локальный домен №%d: «%s» — некорректное имя", i+1, h.Name)
		case seenHost[h.Name]:
			add("error", "локальный домен «%s» указан дважды", h.Name)
		}
		seenHost[h.Name] = true
		if len(h.IPs) == 0 {
			add("error", "локальный домен «%s»: не указан IP-адрес", h.Name)
		}
		for _, ip := range h.IPs {
			if net.ParseIP(ip) == nil {
				add("error", "локальный домен «%s»: «%s» — не IP-адрес", h.Name, ip)
			}
		}
	}
	for _, p := range []struct {
		n string
		v int
	}{{"mixed", s.Inbounds.MixedPort}, {"redirect", s.Inbounds.RedirPort}, {"tproxy", s.Inbounds.TProxyPort}} {
		if p.v < 0 || p.v > 65535 {
			add("error", "порт %s вне диапазона", p.n)
		}
	}
	s.validateProxies(add)
	s.validateMonitor(add)
	if s.Tun.Enabled {
		if _, _, err := net.ParseCIDR(s.Tun.Address); err != nil {
			add("error", "TUN: адрес должен быть в формате CIDR, например 172.19.0.1/30")
		}
	}
	for _, list := range [][]string{s.Firewall.Include, s.Firewall.Exclude, s.Firewall.BypassDst} {
		for _, c := range list {
			if !validIPOrCIDR(c) {
				add("error", "брандмауэр: «%s» — не IP и не подсеть", c)
			}
		}
	}
	if s.Firewall.DNSRedirect && s.DNS.Enabled {
		h, _, err := net.SplitHostPort(s.DNS.Listen)
		if err != nil {
			add("error", "DNS: адрес слушателя должен быть вида 192.168.1.1:1053 или 0.0.0.0:1053")
		} else if ip := net.ParseIP(h); len(s.DNS.ListenIfaces) == 0 && ip != nil && ip.IsLoopback() {
			add("error", "для перехвата DNS брандмауэром DNS-слушатель не может быть на %s: укажите адрес роутера в локальной сети (например 192.168.1.1:1053) или 0.0.0.0:1053 в разделе «DNS»", h)
		}
	}
	for _, name := range s.DNS.ListenIfaces {
		if !ifaceNameRe.MatchString(name) {
			add("error", "DNS: недопустимое имя интерфейса «%s»", name)
		}
	}
	if s.Firewall.Mode == "redirect" && s.Inbounds.RedirPort == 0 {
		add("error", "для режима redirect задайте порт redirect")
	}
	if s.Firewall.Mode == "tproxy" && s.Inbounds.TProxyPort == 0 {
		add("error", "для режима tproxy задайте порт tproxy")
	}
	if s.Firewall.Mode != "off" && len(s.Firewall.LANIfaces) == 0 {
		add("warn", "не выбран LAN-интерфейс: брандмауэр будет применён ко всем входящим интерфейсам")
	}
	return out
}

func validIPOrCIDR(v string) bool {
	if net.ParseIP(v) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(v)
	return err == nil
}

var hostLabel = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// ValidHostname — допустимое DNS-имя (метки из букв, цифр, «-» и «_»; без wildcard и точки на конце).
func ValidHostname(n string) bool {
	if n == "" || len(n) > 253 {
		return false
	}
	for _, l := range strings.Split(n, ".") {
		if !hostLabel.MatchString(l) {
			return false
		}
	}
	return true
}

// normalizeHosts приводит имена к нижнему регистру, убирает «*.», точку на конце, пробелы и пустые адреса.
func normalizeHosts(in []LocalDomain) []LocalDomain {
	var out []LocalDomain
	for _, h := range in {
		n := strings.ToLower(strings.TrimSpace(h.Name))
		n = strings.TrimSuffix(n, ".")
		if strings.HasPrefix(n, "*.") {
			n = n[2:]
			h.Subdomains = true
		}
		h.Name = n
		var ips []string
		for _, ip := range h.IPs {
			if ip = strings.TrimSpace(ip); ip != "" {
				ips = append(ips, ip)
			}
		}
		h.IPs = ips
		if h.Name == "" && len(h.IPs) == 0 {
			continue
		}
		out = append(out, h)
	}
	return out
}

func groupCycle(gs []Group) string {
	idx := map[string]*Group{}
	for i := range gs {
		idx[gs[i].Name] = &gs[i]
	}
	state := map[string]int{}
	var stack []string
	var visit func(n string) string
	visit = func(n string) string {
		g, ok := idx[n]
		if !ok {
			return ""
		}
		switch state[n] {
		case 1:
			return strings.Join(append(stack, n), " → ")
		case 2:
			return ""
		}
		state[n] = 1
		stack = append(stack, n)
		for _, m := range g.Members {
			if c := visit(m); c != "" {
				return c
			}
		}
		stack = stack[:len(stack)-1]
		state[n] = 2
		return ""
	}
	for _, g := range gs {
		if c := visit(g.Name); c != "" {
			return c
		}
	}
	return ""
}

// Для узлов «Системный VPN (интерфейс)» панель создаёт отдельную таблицу маршрутов: пакеты, привязанные к
// интерфейсу (bind_interface), уходят в неё правилом «oif» и выходят через нужный интерфейс, даже если в основной
// таблице нет маршрута по умолчанию через него (так бывает у sstp, l2tp, pptp). Метки не используются: у ядра
// с TUN она занята под собственные пакеты. Таблица и приоритет зависят от номера узла.
const (
	IfaceNodeTableBase = 300
	IfaceNodePrefBase  = 10200
)

// IfaceNodeSlot — порядковый номер включённого узла-интерфейса среди таких же узлов; -1, если это не он.
func (s *Settings) IfaceNodeSlot(name string) int {
	i := 0
	for _, n := range s.Nodes {
		if n.Type != "iface" || n.Disabled || n.BindInterface == "" {
			continue
		}
		if n.Name == name {
			return i
		}
		i++
	}
	return -1
}
