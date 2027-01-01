package model

import "testing"

// Настройки версии 1: 3 мин у «быстрого до сбоя» один раз становятся 30 с, остальное не меняется.
func TestMigrateFailoverInterval(t *testing.T) {
	s := Default()
	s.Version = 1
	s.Groups = []Group{
		{Name: "a", Type: "failover_reserve", Interval: 180},
		{Name: "b", Type: "failover", Interval: 180},
		{Name: "c", Type: "failover", Interval: 90},
		{Name: "d", Type: "urltest", Interval: 180},
	}
	s.Normalize()
	for i, want := range []int{30, 30, 90, 180} {
		if s.Groups[i].Interval != want {
			t.Errorf("%s: %d, ждали %d", s.Groups[i].Name, s.Groups[i].Interval, want)
		}
	}
	if s.Version != SettingsVersion {
		t.Fatalf("версия %d", s.Version)
	}
	// выбранные после этого вручную 3 мин остаются
	s.Groups[0].Interval = 180
	s.Normalize()
	if s.Groups[0].Interval != 180 {
		t.Fatalf("ручной выбор перебит: %d", s.Groups[0].Interval)
	}
}
