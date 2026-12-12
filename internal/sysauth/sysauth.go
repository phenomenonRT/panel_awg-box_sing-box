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

// ErrNoPassword: у пользователя в системе нет пароля (пустое поле или заблокированная запись).
// Пустое поле ввода при этом НЕ считается верным паролем: вход по пустому паролю не принимается никогда.
var ErrNoPassword = errors.New("у пользователя root не задан пароль, поэтому вход по пустому полю невозможен: задайте пароль по SSH командой passwd")

// Verify проверяет пароль root. Пустой пароль не подходит никогда. Ошибка означает, что проверить нельзя
// (нет файла, пароль не задан или заблокирован, формат не поддерживается).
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
			if h == "" || h == "!" || h == "*" || h == "!!" || strings.HasPrefix(h, "!") && !strings.HasPrefix(h, "!$") {
				return "", ErrNoPassword
			}
			return strings.TrimPrefix(h, "!"), nil
		}
	}
	return "", os.ErrNotExist
}
