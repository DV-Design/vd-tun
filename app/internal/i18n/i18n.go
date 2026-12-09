// Package i18n: the user-facing strings of VD-TUN in English and Russian.
//
// The language is "auto" (from the OS), "en" or "ru". T falls back to English for a missing key.
package i18n

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"
)

const (
	EN   = "en"
	RU   = "ru"
	Auto = "auto"
)

var cur atomic.Value // "en" / "ru"

func init() { cur.Store(EN) }

// Set chooses the language; "auto" (or anything unknown) means the OS language. Returns the effective one.
func Set(lang string) string {
	l := lang
	if l != EN && l != RU {
		l = Detect()
	}
	cur.Store(l)
	return l
}

func Lang() string { return cur.Load().(string) }

// Detect: the OS UI language first (a terminal's LANG often differs from it), then the environment.
func Detect() string {
	if l := osLanguage(); l != "" {
		return norm(l)
	}
	for _, v := range []string{os.Getenv("LC_ALL"), os.Getenv("LC_MESSAGES"), os.Getenv("LANG")} {
		if v != "" && v != "C" && v != "POSIX" && v != "C.UTF-8" {
			return norm(v)
		}
	}
	return EN
}

func norm(s string) string {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "ru") {
		return RU
	}
	return EN
}

func T(key string, args ...interface{}) string {
	m := strs[key]
	s, ok := m[Lang()]
	if !ok {
		s, ok = m[EN]
	}
	if !ok {
		s = key
	}
	if len(args) > 0 {
		return fmt.Sprintf(s, args...)
	}
	return s
}

var strs = map[string]map[string]string{
	"app":            {EN: "VD-TUN", RU: "VD-TUN"},
	"starting":       {EN: "Starting…", RU: "Запуск…"},
	"not_started":    {EN: "Could not start", RU: "Не запустился"},
	"working":        {EN: "Working · paths: %d", RU: "Работает · путей: %d"},
	"no_paths":       {EN: "No working paths — searching", RU: "Нет рабочих путей — ищу"},
	"net_line":       {EN: "Network: %s · connections: %d · freezes caught: %d", RU: "Сеть: %s · соединений: %d · заморозок поймано: %d"},
	"mode_off":       {EN: "Configured apps only", RU: "Только для настроенных программ"},
	"mode_off_tip":   {EN: "Proxy 127.0.0.1:1080, system settings untouched", RU: "Прокси 127.0.0.1:1080, система не трогается"},
	"mode_proxy":     {EN: "System proxy", RU: "Системный прокси"},
	"mode_proxy_tip": {EN: "Browsers and most apps; Russian sites go direct", RU: "Браузеры и большинство программ; российские сайты напрямую"},
	"mode_tun":       {EN: "Whole computer (TUN)", RU: "Весь компьютер (TUN)"},
	"mode_tun_tip":   {EN: "All apps; Russian sites go direct; needs administrator rights", RU: "Все программы; российские сайты напрямую; нужны права администратора"},
	"no_singbox":     {EN: "sing-box is missing", RU: "нет sing-box"},
	"need_admin":     {EN: "run as administrator", RU: "нужен запуск с правами администратора"},
	"direct":         {EN: "Allow direct paths to Italy", RU: "Разрешить прямые пути в Италию"},
	"direct_tip":     {EN: "By default everything goes through the Russian entry", RU: "По умолчанию всё идёт через вход в РФ"},
	"status_page":    {EN: "Status page", RU: "Страница состояния"},
	"folder":         {EN: "Settings folder", RU: "Папка настроек"},
	"language":       {EN: "Language / Язык", RU: "Язык / Language"},
	"lang_auto":      {EN: "Automatic", RU: "Автоматически"},
	"quit":           {EN: "Quit", RU: "Выход"},
	"failed":         {EN: "Failed: %s", RU: "Не удалось: %s"},
	"no_profile":     {EN: "No profile yet", RU: "Профиль не добавлен"},
	"no_profile_how": {EN: "Copy your profile link, then “Paste profile link”", RU: "Скопируйте ссылку профиля и нажмите «Вставить ссылку профиля»"},
	"profile":        {EN: "Profile: %s", RU: "Профиль: %s"},
	"paste_link":     {EN: "Paste profile link", RU: "Вставить ссылку профиля"},
	"paste_tip":      {EN: "Adds the profile whose link is in the clipboard", RU: "Добавляет профиль по ссылке из буфера обмена"},
	"update_profile": {EN: "Update profile now", RU: "Обновить профиль"},
	"profile_added":  {EN: "Profile added: %s", RU: "Профиль добавлен: %s"},
	"no_link":        {EN: "no profile link in the clipboard", RU: "в буфере обмена нет ссылки профиля"},
	"suspended":      {EN: "Access paused by the administrator", RU: "Доступ приостановлен администратором"},
	"revoked":        {EN: "Profile revoked", RU: "Профиль отозван"},
	// window
	"connected":      {EN: "Protected", RU: "Защищено"},
	"disconnected":   {EN: "Off", RU: "Выключено"},
	"connect":        {EN: "Connect", RU: "Подключить"},
	"disconnect":     {EN: "Disconnect", RU: "Отключить"},
	"add_title":      {EN: "Add your profile", RU: "Добавьте профиль"},
	"add_hint":       {EN: "Copy the profile link from your personal page and paste it here.", RU: "Скопируйте ссылку профиля со своей личной страницы и вставьте сюда."},
	"link_ph":        {EN: "vdtun://… or https://…", RU: "vdtun://… или https://…"},
	"paste":          {EN: "Paste", RU: "Вставить"},
	"add":            {EN: "Add", RU: "Добавить"},
	"adding":         {EN: "Adding…", RU: "Добавляю…"},
	"bad_link":       {EN: "This is not a profile link", RU: "Это не ссылка профиля"},
	"settings":       {EN: "Settings", RU: "Настройки"},
	"mode":           {EN: "What goes through VD-TUN", RU: "Что идёт через VD-TUN"},
	"change_profile": {EN: "Change profile", RU: "Сменить профиль"},
	"open_folder":    {EN: "Log folder", RU: "Папка с журналом"},
	"retry":          {EN: "Try again", RU: "Повторить"},
	"open_window":    {EN: "Open VD-TUN", RU: "Открыть VD-TUN"},
	"close_hint":     {EN: "You can close this window: VD-TUN keeps working in the tray.", RU: "Окно можно закрыть: VD-TUN продолжит работать в трее."},
	"close_hint_mac": {EN: "You can close this window: VD-TUN keeps working in the menu bar.", RU: "Окно можно закрыть: VD-TUN продолжит работать в строке меню."},
	"quit_confirm":   {EN: "Quit VD-TUN? The internet will go without the VPN.", RU: "Выйти из VD-TUN? Интернет пойдёт без VPN."},
	"run_admin":      {EN: "Restart as administrator", RU: "Перезапустить с правами администратора"},
	"tun_short":      {EN: "All apps; Russian sites go direct", RU: "Все программы; российские сайты напрямую"},
	"dt_title":       {EN: "Direct connection to Italy", RU: "Прямое подключение к Италии"},
	"dt_about":       {EN: "The test connects to the server in Italy directly, without the Russian server, and downloads 1 MB on each path.", RU: "Проверка подключается к серверу в Италии напрямую, без сервера в России, и скачивает 1 МБ по каждому пути."},
	"dt_button":      {EN: "Test", RU: "Проверить"},
	"dt_again":       {EN: "Test again", RU: "Проверить снова"},
	"dt_running":     {EN: "Testing… %d of %d", RU: "Проверяю… %d из %d"},
	"dt_never":       {EN: "Not tested in this network yet.", RU: "В этой сети ещё не проверялось."},
	"dt_works":       {EN: "Works in this network: %d of %d paths, up to %s Mbit/s (via Russia: %s).", RU: "Работает в этой сети: %d из %d путей, до %s Мбит/с (через Россию: %s)."},
	"dt_slower":      {EN: "Works, but slower than via Russia: %s against %s Mbit/s. Better leave it off.", RU: "Работает, но медленнее, чем через Россию: %s против %s Мбит/с. Лучше оставить выключенным."},
	"dt_blocked":     {EN: "Does not work in this network: the connection stops after %d KB (blocking). Leave it off.", RU: "Не работает в этой сети: соединение обрывается после %d КБ (блокировка). Оставьте выключенным."},
	"dt_unreachable": {EN: "Does not work in this network: the server in Italy cannot be reached directly. Leave it off.", RU: "Не работает в этой сети: сервер в Италии напрямую недоступен. Оставьте выключенным."},
	"dt_none":        {EN: "Your profile has no direct paths.", RU: "В вашем профиле нет прямых путей."},
	"dt_ru_mbps":     {EN: "%s Mbit/s", RU: "%s Мбит/с"},
	"dt_ru_fail":     {EN: "not working now", RU: "сейчас не работает"},
	"dt_when":        {EN: "Tested %s · network %s", RU: "Проверено %s · сеть %s"},
	"dt_enable":      {EN: "Turn on direct paths", RU: "Включить прямые пути"},
	"dt_disable":     {EN: "Turn off direct paths", RU: "Выключить прямые пути"},
	"dt_on_bad":      {EN: "Direct paths are on, but they do not work here.", RU: "Прямые пути включены, но здесь они не работают."},
	"network":        {EN: "Network: %s", RU: "Сеть: %s"},
}
