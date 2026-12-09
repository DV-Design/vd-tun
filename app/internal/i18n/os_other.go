//go:build !darwin && !windows

package i18n

func osLanguage() string { return "" }
