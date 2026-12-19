package supervisor

import "sync"

const hostMapMax = 3000

// HostMap помнит, какое имя и какое устройство стояли за адресом назначения: пары берутся из списка
// соединений ядра (там есть и домен, и IP). Нужна, чтобы в «Ошибках соединений» рядом с IP был сайт,
// даже когда DNS-журнал выключен. Только в памяти.
type HostMap struct {
	mu sync.Mutex
	m  map[string]hostRec
}

type hostRec struct{ host, client string }

// Note запоминает пару; пустые поля и IP-адреса вместо имени игнорируются.
func (h *HostMap) Note(ip, host, client string) {
	if ip == "" || host == "" || host == ip {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil || len(h.m) >= hostMapMax {
		h.m = make(map[string]hostRec, 256) // проще и дешевле, чем вытеснять по одному
	}
	h.m[ip] = hostRec{host, client}
}

// Lookup возвращает последние известные имя и устройство для адреса.
func (h *HostMap) Lookup(ip string) (host, client string) {
	if ip == "" {
		return "", ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.m[ip]
	return r.host, r.client
}
