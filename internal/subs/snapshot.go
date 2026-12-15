package subs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"

	"corepanel/internal/importer"
)

// Снимок подписки — то, что скачано с сервера провайдера (до фильтра), во временном каталоге. Нужен, чтобы при
// перезапуске панели (обновлении, сбое) узлы появились сразу, без обращения к провайдеру. После перезагрузки роутера
// каталога нет, и подписка скачивается заново.
type snapshot struct {
	URL       string          `json:"url"`
	At        int64           `json:"at"` // Unix, секунды
	UserAgent string          `json:"user_agent,omitempty"`
	Result    importer.Result `json:"result"`
}

func (m *Manager) snapshotPath(url string) string {
	sum := sha256.Sum256([]byte(url))
	return filepath.Join(m.Dir, hex.EncodeToString(sum[:8])+".json")
}

func (m *Manager) saveSnapshot(s snapshot) {
	if m.Dir == "" {
		return
	}
	b, err := json.Marshal(s)
	if err != nil {
		return
	}
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return
	}
	path := m.snapshotPath(s.URL)
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		if os.Rename(tmp, path) != nil {
			_ = os.Remove(tmp)
		}
	}
}

func (m *Manager) loadSnapshot(url string) (snapshot, bool) {
	var s snapshot
	if m.Dir == "" {
		return s, false
	}
	b, err := os.ReadFile(m.snapshotPath(url))
	if err != nil || json.Unmarshal(b, &s) != nil || s.URL != url || len(s.Result.Nodes) == 0 {
		return snapshot{}, false
	}
	return s, true
}

func (m *Manager) dropSnapshot(url string) {
	if m.Dir != "" {
		_ = os.Remove(m.snapshotPath(url))
	}
}

// InRAM сообщает, что каталог лежит в оперативной памяти (tmpfs/ramfs). На роутерах с OpenWrt и Entware /tmp именно такой;
// на обычном Linux с /tmp на диске «только в ОЗУ» было бы неправдой, и панель об этом предупреждает.
func InRAM(dir string) bool {
	for d := dir; ; d = filepath.Dir(d) {
		var st syscall.Statfs_t
		if syscall.Statfs(d, &st) == nil {
			switch uint32(st.Type) {
			case 0x01021994, 0x858458f6: // TMPFS_MAGIC, RAMFS_MAGIC
				return true
			}
			return false
		}
		if filepath.Dir(d) == d {
			return false
		}
	}
}
