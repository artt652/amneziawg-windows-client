# AmneziaWG для Windows со встроенным wg-obfuscator

Форк [amneziawg-windows-client](https://github.com/amnezia-vpn/amneziawg-windows-client): клиент
сам говорит по протоколу [wg-obfuscator](https://github.com/ClusterM/wg-obfuscator) v1.6, без
отдельного процесса обфускатора на `127.0.0.1`. Тот же код, что в Android-форке
[artt652/amneziawg-android](https://github.com/artt652/amneziawg-android) (ветка `wg-obfuscator`).

## Скачать

Pre-release **obfs-latest** в разделе Releases: MSI для x86, amd64 и arm64, обновляется при
каждом push в ветку `wg-obfuscator`. MSI не подписан: при первом запуске SmartScreen покажет
предупреждение («Подробнее» → «Выполнить в любом случае»).

Пакет ставится вместо официального AmneziaWG (тот же код обновления MSI и те же службы),
туннели сохраняются. Автообновление в неподписанной сборке отключено, поэтому официальный
клиент её не заменит сам. Обычные туннели WireGuard и AmneziaWG работают как раньше.

## Настройка туннеля

В секции `[Interface]`:

```ini
ObfuscatorKey = <key сервера wg-obfuscator>
ObfuscatorMasking = STUN      # NONE | STUN | AUTO (AUTO = NONE на клиенте)
ObfuscatorMaxDummy = 4        # 0..1024, по умолчанию 4
```

`Endpoint` в `[Peer]` указывает прямо на обфускатор сервера, например `91.x.x.x:17379`.

Можно импортировать файл, где конфиг WireGuard и конфиг wg-obfuscator (секция `[main]`, как во
втором QR-коде WireGuard Obfuscator Easy) лежат вместе: ключ и маскировка переносятся в
`[Interface]`, а `Endpoint = 127.0.0.1:<source-lport>` заменяется на `target`.

Ограничения:

- `ObfuscatorKey` нельзя совмещать с обфускацией AmneziaWG (`Jc`, `S1`–`S4`, `H1`–`H4`, `I1`–`I5`):
  wg-obfuscator понимает только стандартные заголовки WireGuard. Нейтральные значения (`Jc = 0`,
  `H1 = 1` …) допустимы.
- Ключ не длиннее 255 байт и без `=`.

## Что изменено

| Где | Что |
| --- | --- |
| `amneziawg-windows/` | библиотека [amneziawg-windows](https://github.com/amnezia-vpn/amneziawg-windows) (upstream `e90531d`), подключена через `replace` в `go.mod` |
| `amneziawg-windows/obfs/` | протокол wg-obfuscator как обёртка `conn.Bind` (из Android-форка) + проброс `BindSocketToInterface` для маршрута по умолчанию |
| `amneziawg-windows/conf/` | поля `Obfuscator*`, проверки, импорт секции `[main]` |
| `amneziawg-windows/tunnel/service.go` | `obfuscator_*` вынимаются из UAPI, bind оборачивается |
| `ui/` | подсветка новых ключей в редакторе, строка «wg-obfuscator» в окне туннеля (ключ не показывается) |
| `locales/ru` | перевод новых строк |
| `.github/workflows/obfs-msi.yml` | тесты + MSI, pre-release `obfs-latest` |

Обновление библиотеки из upstream: заменить содержимое `amneziawg-windows/` (кроме `obfs/`,
`conf/obfuscator*.go`) новой версией и заново применить правки в `conf/config.go`,
`conf/parser.go`, `conf/writer.go`, `tunnel/service.go`, `service.go`.
