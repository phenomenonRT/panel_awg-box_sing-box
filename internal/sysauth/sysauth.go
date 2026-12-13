// Package sysauth проверяет пароль пользователя root по файлам shadow роутера —
// тот же пароль, что и для входа по SSH.
package sysauth

import (
	"bufio"
	"errors"
	"os"
	"strings"
)

// ShadowFiles — где искать пароль root: OpenWrt, затем Entware (Keenetic).
var ShadowFiles = []string{"/etc/shadow", "/opt/etc/shadow"}

// ErrNoPassword: у пользователя в shadow пустое поле пароля (на роутере это «вход без пароля»).
var ErrNoPassword = errors.New("у пользователя root не задан пароль")

// ErrLocked: вход по паролю для записи закрыт (`*`, `!`). Пустое поле тут не подходит никогда.
var ErrLocked = errors.New("запись root в shadow закрыта для входа по паролю (в поле пароля `*` или `!`): задайте пароль по SSH командой passwd")

// Verify проверяет пароль root. Пустое поле — не пароль: оно подходит только там, где пароля нет вовсе,
// и это решает Blank, а не Verify. Ошибка означает, что проверить нельзя
// (нет файла, пароль не задан или закрыт, формат не поддерживается).
func Verify(user, pw string) (bool, error) {
	var firstErr error
	for _, f := range ShadowFiles {
		h, err := rootHash(f, user)
		if err != nil {
			if firstErr == nil && !errors.Is(err, os.ErrNotExist) {
				firstErr = err
			}
			continue
		}
		if pw == "" { // пароль в системе есть, а поле пустое: просто неверный пароль
			return false, nil
		}
		okp, err := Check(pw, h)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if okp {
			return true, nil
		}
		firstErr = nil
		return false, nil
	}
	if firstErr == nil {
		firstErr = errors.New("у root не задан пароль (выполните по SSH команду passwd) или нет файла shadow")
	}
	return false, firstErr
}

// Blank: в системе у пользователя нет пароля — в shadow есть запись с пустым полем хеша, и ни один из файлов
// не содержит настоящего пароля. Так же ведёт себя вход на сам роутер: пустой пароль подходит.
// Закрытая запись (`*`, `!`) и отсутствие записи — не «пустой пароль».
func Blank(user string) bool {
	blank := false
	for _, f := range ShadowFiles {
		_, err := rootHash(f, user)
		switch {
		case err == nil, errors.Is(err, ErrLocked): // есть пароль или вход закрыт: пустое поле не подходит
			return false
		case errors.Is(err, ErrNoPassword):
			blank = true
		}
	}
	return blank
}

func rootHash(path, user string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), ":")
		if len(parts) > 1 && parts[0] == user {
			h := parts[1]
			if h == "" {
				return "", ErrNoPassword
			}
			if h == "!" || h == "*" || h == "!!" || strings.HasPrefix(h, "!") && !strings.HasPrefix(h, "!$") {
				return "", ErrLocked
			}
			return strings.TrimPrefix(h, "!"), nil
		}
	}
	return "", os.ErrNotExist
}
