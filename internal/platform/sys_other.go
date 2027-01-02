//go:build !linux

package platform

import "runtime"

func machine() string { return runtime.GOARCH }

// TotalBytes на не-Linux системах не определяется.
func TotalBytes(path string) uint64 { return 0 }

// FreeBytes на не-Linux системах не определяется (панель рассчитана на роутеры).
func FreeBytes(path string) uint64 { return 0 }
