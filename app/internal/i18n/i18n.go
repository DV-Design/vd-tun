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
	"direct":         {EN: "Use the direct path automatically", RU: "Автоматически использовать прямой путь"},
	"direct_tip":     {EN: "VD-TUN checks the direct path to Italy in each network: where it works, traffic goes straight there, where it freezes or breaks, through Russia. Where it is closed, the server in Italy tries to connect to your computer itself, about a minute after you connect. Turn off to always go through Russia.", RU: "VD-TUN проверяет прямой путь в Италию в каждой сети: где он работает, трафик идёт напрямую, где замерзает или пропадает — через Россию. Где он закрыт, сервер в Италии примерно через минуту после включения пробует сам подключиться к вашему компьютеру. Выключите, чтобы всегда ходить через Россию."},
	"advanced":       {EN: "Advanced", RU: "Дополнительно"},
	"stats":          {EN: "Send an anonymous summary", RU: "Отправлять анонимную сводку"},
	"stats_tip":      {EN: "Every 6 hours: how many path checks passed, how long they took and how often connections froze, per kind of network (Wi-Fi, computer, or the mobile operator's code). No addresses, sites or network names. Helps us fix connections for everyone on your operator.", RU: "Раз в 6 часов: сколько проверок путей прошло, сколько они заняли и как часто зависали соединения, по типу сети (Wi-Fi, компьютер или код мобильного оператора). Без адресов, сайтов и названий сетей. Помогает чинить связь у всех на вашем операторе."},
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
	"connected":        {EN: "Protected", RU: "Защищено"},
	"disconnected":     {EN: "Off", RU: "Выключено"},
	"connect":          {EN: "Connect", RU: "Подключить"},
	"disconnect":       {EN: "Disconnect", RU: "Отключить"},
	"add_title":        {EN: "Add your profile", RU: "Добавьте профиль"},
	"add_hint":         {EN: "Copy the profile link from your personal page and paste it here.", RU: "Скопируйте ссылку профиля со своей личной страницы и вставьте сюда."},
	"link_ph":          {EN: "vdtun://… or https://…", RU: "vdtun://… или https://…"},
	"paste":            {EN: "Paste", RU: "Вставить"},
	"add":              {EN: "Add", RU: "Добавить"},
	"adding":           {EN: "Adding…", RU: "Добавляю…"},
	"bad_link":         {EN: "This is not a profile link", RU: "Это не ссылка профиля"},
	"settings":         {EN: "Settings", RU: "Настройки"},
	"mode":             {EN: "What goes through VD-TUN", RU: "Что идёт через VD-TUN"},
	"change_profile":   {EN: "Change profile", RU: "Сменить профиль"},
	"open_folder":      {EN: "Log folder", RU: "Папка с журналом"},
	"retry":            {EN: "Try again", RU: "Повторить"},
	"open_window":      {EN: "Open VD-TUN", RU: "Открыть VD-TUN"},
	"close_hint":       {EN: "You can close this window: VD-TUN keeps working in the tray.", RU: "Окно можно закрыть: VD-TUN продолжит работать в трее."},
	"close_hint_mac":   {EN: "You can close this window: VD-TUN keeps working in the menu bar.", RU: "Окно можно закрыть: VD-TUN продолжит работать в строке меню."},
	"quit_confirm":     {EN: "Quit VD-TUN? The internet will go without the VPN.", RU: "Выйти из VD-TUN? Интернет пойдёт без VPN."},
	"run_admin":        {EN: "Restart as administrator", RU: "Перезапустить с правами администратора"},
	"tun_short":        {EN: "All apps; Russian sites go direct", RU: "Все программы; российские сайты напрямую"},
	"dt_title":         {EN: "Direct path to Italy", RU: "Прямой путь в Италию"},
	"dt_about":         {EN: "Speed test: downloads 1 MB on each direct path and on the best path via Russia.", RU: "Тест скорости: скачивает 1 МБ по каждому прямому пути и по лучшему пути через Россию."},
	"dt_button":        {EN: "Test speed", RU: "Проверить скорость"},
	"dt_again":         {EN: "Test again", RU: "Проверить снова"},
	"dt_running":       {EN: "Testing… %d of %d", RU: "Проверяю… %d из %d"},
	"dt_never":         {EN: "Not tested in this network yet.", RU: "В этой сети ещё не проверялось."},
	"dt_works":         {EN: "Works in this network: %d of %d paths, up to %s Mbit/s (via Russia: %s).", RU: "Работает в этой сети: %d из %d путей, до %s Мбит/с (через Россию: %s)."},
	"dt_slower":        {EN: "Works, but slower than via Russia: %s against %s Mbit/s.", RU: "Работает, но медленнее, чем через Россию: %s против %s Мбит/с."},
	"dt_blocked":       {EN: "Does not work in this network: the connection stops after %d KB (blocking).", RU: "Не работает в этой сети: соединение обрывается после %d КБ (блокировка)."},
	"dt_unreachable":   {EN: "Does not work in this network: the server in Italy cannot be reached directly.", RU: "Не работает в этой сети: сервер в Италии напрямую недоступен."},
	"download":         {EN: "Download", RU: "Загрузка"},
	"upload":           {EN: "Upload", RU: "Отдача"},
	"total":            {EN: "total %s", RU: "всего %s"},
	"session":          {EN: "Session %s", RU: "Сеанс %s"},
	"need_helper":      {EN: "needs a one-time permission (administrator password)", RU: "нужно один раз разрешить (пароль администратора)"},
	"update_helper":    {EN: "the permission needs renewing after the update (administrator password)", RU: "после обновления разрешение нужно обновить (пароль администратора)"},
	"helper_button":    {EN: "Allow whole-computer mode", RU: "Разрешить режим «весь компьютер»"},
	"helper_prompt":    {EN: "VD-TUN wants to install its helper for whole-computer mode.", RU: "VD-TUN устанавливает помощника для режима «весь компьютер»."},
	"helper_cancelled": {EN: "Not allowed: the administrator password was not entered.", RU: "Не разрешено: пароль администратора не введён."},
	"helper_noanswer":  {EN: "The helper was installed but does not answer. Try again or restart the Mac.", RU: "Помощник установлен, но не отвечает. Попробуйте ещё раз или перезагрузите Mac."},
	"upd_available":    {EN: "Update available: version %s", RU: "Доступно обновление: версия %s"},
	"upd_button":       {EN: "Update", RU: "Обновить"},
	"upd_downloading":  {EN: "Downloading the update… %d%%", RU: "Загрузка обновления… %d%%"},
	"upd_installing":   {EN: "Installing the update…", RU: "Установка обновления…"},
	"upd_failed":       {EN: "Could not update: %s", RU: "Не удалось обновить: %s"},
	"upd_move_app":     {EN: "move VD-TUN to the Applications folder and open it from there", RU: "перенесите VD-TUN в папку «Программы» и откройте оттуда"},
	"version":          {EN: "Version %s", RU: "Версия %s"},
	"mac_hide":         {EN: "Close Window", RU: "Закрыть окно"},
	"mac_edit":         {EN: "Edit", RU: "Правка"},
	"mac_window":       {EN: "Window", RU: "Окно"},
	"boost_on":         {EN: "Channel boost is on", RU: "Усиление канала включено"},
	"boost_tip":        {EN: "Traffic goes straight to the server in Italy", RU: "Трафик идёт напрямую через сервер в Италии"},
	"ds_ok":            {EN: "Works in this network: traffic goes straight to Italy.", RU: "Работает в этой сети: трафик идёт напрямую в Италию."},
	"ds_down":          {EN: "Does not work in this network since %s: traffic goes through Russia. Next check around %s.", RU: "Не работает в этой сети с %s: трафик идёт через Россию. Следующая проверка около %s."},
	"ds_checking":      {EN: "Checking the direct path in this network…", RU: "Проверяю прямой путь в этой сети…"},
	"ds_off":           {EN: "Off: traffic always goes through Russia.", RU: "Выключено: трафик всегда идёт через Россию."},
	"ds_none":          {EN: "Your profile has no direct paths.", RU: "В вашем профиле нет прямых путей."},
	"dt_none":          {EN: "Your profile has no direct paths.", RU: "В вашем профиле нет прямых путей."},
	"dt_ru_mbps":       {EN: "%s Mbit/s", RU: "%s Мбит/с"},
	"dt_ru_fail":       {EN: "not working now", RU: "сейчас не работает"},
	"dt_when":          {EN: "Tested %s · network %s", RU: "Проверено %s · сеть %s"},
	"network":          {EN: "Network: %s", RU: "Сеть: %s"},
}
