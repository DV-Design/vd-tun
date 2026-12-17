VD-TUN for Mac — trial version                              (по-русски ниже)

Install
1. Unzip and drag VD-TUN.app to Applications.
   Needs macOS 13 or newer, Apple Silicon or Intel.
2. First launch: the app is not signed by Apple yet, so macOS may refuse once. Then: System Settings →
   Privacy & Security → Open Anyway (macOS 13 and 14: right-click VD-TUN.app → Open → Open).
3. An arch icon appears in the menu bar. There is no window; everything is in that menu.
4. Add your profile: copy the profile link you got from us (it starts with vdtun:// or https://),
   then choose "Paste profile link" in the menu. The profile then updates by itself.

Icon: filled arch — working, the system goes through it; outline — "Configured apps only" mode;
red — no working path right now, the app is searching.

Modes (menu)
  System proxy (default): browsers and most apps go through VD-TUN. Russian sites (.ru, .рф, .su) go direct.
  Whole computer (TUN): all apps. For now only when started with administrator rights.
  Configured apps only: system settings untouched; proxy 127.0.0.1:1080 (SOCKS5 and HTTP).

The faster way is used by itself whenever it works; its switch is in Settings → Advanced → "Speed boost".
Language: Settings → Language / Язык.
"Status page" shows which paths work in the current network. On quit the previous proxy settings are restored.

------------------------------------------------------------------------------------------------------------

VD-TUN для Mac — пробная версия

Установка
1. Распакуйте архив и перетащите VD-TUN.app в «Программы».
   Нужна macOS 13 или новее, процессор Apple Silicon или Intel.
2. Первый запуск: программа пока не подписана Apple, поэтому macOS может один раз отказать. Тогда: «Системные
   настройки» → «Конфиденциальность и безопасность» → «Всё равно открыть» (macOS 13 и 14: правый клик → «Открыть»).
3. В строке меню появится значок-арка. Окна у программы нет, всё управление в этом меню.
4. Добавьте профиль: скопируйте ссылку профиля, которую вы получили от нас (начинается с vdtun:// или
   https://), и выберите в меню «Вставить ссылку профиля». Дальше профиль обновляется сам.

Значок: закрашенная арка — работает, система идёт через неё; контур — режим «Только для настроенных
программ»; красная — рабочих путей сейчас нет, программа ищет новые.

Режимы (в меню)
  «Системный прокси» (по умолчанию): браузеры и большинство программ идут через VD-TUN.
     Российские сайты (.ru, .рф, .su) открываются напрямую.
  «Весь компьютер (TUN)»: все программы. Пока только при запуске с правами администратора.
  «Только для настроенных программ»: система не трогается, прокси 127.0.0.1:1080 (SOCKS5 и HTTP).

Все пути по умолчанию идут через вход в России. Прямые пути в Италию — только если вы сами поставите
галочку «Разрешить прямые пути в Италию». Язык: меню → «Язык / Language».
«Страница состояния» показывает, какие пути работают в текущей сети. При выходе прежние настройки
прокси возвращаются на место.
