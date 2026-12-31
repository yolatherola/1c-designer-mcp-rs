# 1C Designer MCP на Rust

Локальный сервер [Model Context Protocol](https://modelcontextprotocol.io/) для инструментов разработки 1С на Windows x64. Работает через стандартные потоки ввода и вывода. Первая открытая версия для разработчиков.

## Что можно попробовать без 1С

| Задача | Команда MCP | Вход |
|---|---|---|
| Узнать возможности процесса | `designer_status` | Запуск без параметров |
| Разобрать структуру формы | `inspect_form_layout` | Один Form.xml или Form.bin |
| Сравнить обычную и управляемую формы | `compare_form_layout` | Пара Form.bin и Form.xml |
| Построить локальную HTML-схему | `render_form_preview` | Та же пара и разрешённый каталог вывода |

HTML показывает структуру исходников. Вид формы в клиенте нужно проверять отдельно. Для этих команд достаточно собранного сервера. Python, .NET, Core.As и Снегопат не требуются.

## Первый запуск — разобрать учебную форму

Понадобятся Windows x64, Rust с Cargo и компоновщик для выбранной платформы. В PowerShell из корня проекта соберите сервер и запустите автономные тесты.

```powershell
cargo build --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked
cargo test --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked
```

[Учебный XML](examples/Form.xml) содержит группу «Параметры» и поле «Период». Это минимальный пример для разбора. Не загружайте его в конфигурацию. Команды ниже создают временный профиль только для чтения этого файла и печатают настройки для клиентов с разделом `mcpServers`.

```powershell
$exe = (Resolve-Path .\components\designer-mcp-rs\target\release\designer-mcp.exe).Path
$form = (Resolve-Path .\examples\Form.xml).Path
$hash = (Get-FileHash -LiteralPath $form -Algorithm SHA256).Hash.ToLowerInvariant()
$dir = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
$profilePath = Join-Path $dir.FullName 'forms.json'
$manifest = @{files = @(@{path = $form; sha256 = $hash})} | ConvertTo-Json -Depth 4
[IO.File]::WriteAllText($profilePath, $manifest, [Text.UTF8Encoding]::new($false))
$pin = (Get-FileHash -LiteralPath $profilePath -Algorithm SHA256).Hash.ToLowerInvariant()
@{mcpServers = @{designer = @{command = $exe; args = @('--form-layout', $profilePath, '--sha256', $pin)}}} | ConvertTo-Json -Depth 6
```

Добавьте запись `designer` в настройки своего MCP-клиента, сохранив другие подключения. Попросите ассистента выполнить следующий запрос.

> Вызови inspect_form_layout для файла examples/Form.xml. Используй абсолютный путь в source_path, kind равный managed и SHA-256 исходного файла в нижнем регистре в expected_sha256. Назови группу и вложенное поле.

Ожидаемый результат — «Параметры → Период». При изменении XML сначала проверьте правку, затем создайте профиль заново. Профиль задаёт доступ локального процесса. Учитывайте, что MCP-клиент может передавать результаты модели.

## Границы первой версии

- Сервер собирается для Windows x64. Есть проверки установленных клиентов 1С 8.3.27.1859 x86 и x64. Подключение к редактору этой версии ещё предстоит проверить для обеих разрядностей.
- Специальные режимы работы с учебной базой, хранилищем и несохранённым текстом требуют дополнительных локальных компонентов. Платформа 1С, DLL редактора, внешний транспорт и готовые профили в этот репозиторий не входят. Не используйте эти режимы на рабочих базах.
- Сохранение конфигурации, обновление базы и помещение в хранилище являются отдельными операциями. Сверяйте владельца и исходный текст. При неизвестном результате сначала установите исход операции.

[Справочник режимов](components/designer-mcp-rs/README.md) · [Как предложить изменение](CONTRIBUTING.md) · [MIT](LICENSE)
