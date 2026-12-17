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
	"no_paths":       {EN: "Looking for a connection…", RU: "Ищу соединение…"},
	"mode_off":       {EN: "Configured apps only", RU: "Только для настроенных программ"},
	"mode_off_tip":   {EN: "Proxy 127.0.0.1:1080, system settings untouched", RU: "Прокси 127.0.0.1:1080, система не трогается"},
	"mode_proxy":     {EN: "System proxy", RU: "Системный прокси"},
	"mode_proxy_tip": {EN: "Browsers and most apps; Russian sites go direct", RU: "Браузеры и большинство программ; российские сайты напрямую"},
	"mode_tun":       {EN: "Whole computer (TUN)", RU: "Весь компьютер (TUN)"},
	"mode_tun_tip":   {EN: "All apps; Russian sites go direct; needs administrator rights", RU: "Все программы; российские сайты напрямую; нужны права администратора"},
	"no_singbox":     {EN: "sing-box is missing", RU: "нет sing-box"},
	"need_admin":     {EN: "run as administrator", RU: "нужен запуск с правами администратора"},
	"direct":         {EN: "Speed boost", RU: "Ускорение"},
	"direct_tip":     {EN: "Turns on by itself whenever possible. Turn it off only if the connection is unstable.", RU: "Включается само, когда это возможно. Выключайте, только если связь работает нестабильно."},
	"advanced":       {EN: "Advanced", RU: "Дополнительно"},
	"stats":          {EN: "Send an anonymous summary", RU: "Отправлять анонимную сводку"},
	"stats_tip":      {EN: "Every 6 hours it reports how well the connection worked on your operator. No addresses, sites or network names. Helps improve the connection for everyone.", RU: "Раз в 6 часов сообщает, как работала связь у вашего оператора. Без адресов, сайтов и названий сетей. Помогает улучшать связь для всех."},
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
	"boost_on":         {EN: "Speed boost is on", RU: "Ускорение включено"},
	"network":          {EN: "Network: %s", RU: "Сеть: %s"},
}
