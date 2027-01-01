# 1C Designer MCP на Rust

Локальный сервер [Model Context Protocol](https://modelcontextprotocol.io/) для инструментов разработки 1С на Windows x64. Работает через стандартные потоки ввода и вывода. Проект открыт под MIT.

[English](README.en.md) · [Что изменилось](CHANGELOG.md) · [Предложить идею или сообщить об ошибке](https://github.com/yolatherola/1c-designer-mcp-rs/issues)

## Что можно попробовать без 1С

| Задача | Команда MCP | Вход |
|---|---|---|
| Узнать возможности процесса | `designer_status` | Запуск без параметров |
| Получить [список типов модулей, форм и XML-макетов](components/designer-mcp-rs/README.md#как-узнать-какие-пакеты-поддерживает-сборка) | `prepared_capabilities` с `{}` | Запуск с `--require-runtime-sha256 <sha256>` |
| [Подготовить существующие управляемые формы](components/designer-mcp-rs/README.md#как-подготовить-существующие-управляемые-формы) | `prepare_form_change` или `prepare_form_batch_change` | Две закреплённые локальные копии, до 32 форм, без загрузки в базу |
| Разобрать структуру формы | `inspect_form_layout` | Один Form.xml или Form.bin |
| Найти обработчик кнопки | `inspect_form_layout` с `check_commands` | Form.xml и отдельно разрешённый Form/Module.bsl |
| Сравнить обычную и управляемую формы | `compare_form_layout` | Пара Form.bin и Form.xml |
| Построить локальную HTML-схему | `render_form_preview` | Та же пара и разрешённый каталог вывода |
| Подготовить модули обычных форм и веб-сервисов | `prepare_resource_module_change` и `prepare_resource_module_batch` | XML 2.11, сохранённый Form.bin или Module.bsl и новый текст для каждого из 1–32 объектов |
| Сверить модули с основной конфигурацией | `prepare_existing_module_deployment` в режиме `rust-module-preflight-v3` | Отдельная учебная FileDB и проверенные одиночные пакеты. Без применения |
| Применить пакет модулей на учебной базе | `apply_mixed_package` в отдельном режиме `rust-module-deployment-v4` | Новая искусственная FileDB 8.3.18 без хранилища, разрешения на сохранение и обычное обновление |
| Изменить модуль существующей управляемой формы отчёта и получить версию во второй учебной базе | `capture_repository_object`, `save_repository_module`, `commit_repository_module`, `get_repository_module` | [Профиль managedReportForm](components/designer-mcp-rs/README.md#хранилище--модуль-существующей-управляемой-формы-отчёта), два учебных клиента 8.3.18 и отдельное разрешение на каждый шаг |
| Изменить разметку и модуль формы отчёта по плану | `managedReportForm.reviewedPlan` | [Одна форма, два учебных пользователя, проверка версии](components/designer-mcp-rs/README.md#план-формы-в-учебном-хранилище) |
| Прочитать BSL после изменения только разметки | `--saved-modules` с `--committed-module` | В первой учебной базе сверяются полные ресурсы обеих версий и текст модуля |
| Сравнить BSL формы до обновления базы и после помещения | `saved_observe_module`, `saved_read_module_slice`, `saved_search_symbols`, `saved_get_context` | Закрытый первый клиент той же учебной пары. Запустите `--saved-modules` отдельно для `database_saved` и `main_saved` с `--committed-module`. Доступ только на чтение |
| Подготовить изменения существующих форм по точному списку файлов | `plan_change`, `prepare_forms_from_plan` | [Локальный план](components/designer-mcp-rs/README.md#локальный-план-для-132-существующих-управляемых-форм) для 1–32 форм. Две закреплённые копии, без запуска 1С |
| Применить план управляемых форм | `rust-managed-form-deployment-v1` | [Сохранение и обновление на искусственной FileDB 8.3.18 x86](components/designer-mcp-rs/README.md#применение-плана-существующих-управляемых-форм) |
| Подготовить изменение макета отчёта | `prepare_template_change` и `prepare_report_template_deployment` | Две локальные версии XML и профиль с контрольными суммами |
| Подготовить и проверить от 1 до 32 макетов | `prepare_template_batch_change` | XML выбранных макетов, их описания и родители в двух каталогах |

HTML показывает структуру исходников. Вид формы в клиенте нужно проверять отдельно. Для работы с файлами достаточно собранного сервера. Сверка с основной конфигурацией дополнительно требует отдельной учебной базы и платформы 1С. Python, .NET, Core.As и Снегопат не требуются.

## Какой контекст BSL получает помощник

В уже прочитанных сохранённых модулях можно искать функции и процедуры через `saved_search_symbols`, а затем получать прямые вызовы через `saved_get_context`. Для несохранённого текста есть отдельный снимок редактора. Например, `live_get_editor_context` показывает, кто вызывает процедуру внутри этого снимка и кого она вызывает сама. Неоднозначные связи отмечаются отдельно. Индекса всей конфигурации пока нет.

Для поиска между модулями добавьте параметр [`incoming`](components/designer-mcp-rs/README.md) к `saved_get_context` или `live_get_context`. Например, при поиске `Итоги.Итог()` в трёх учебных модулях сервер показывает вызов в процедуре `Печать` и пропускает одноимённый локальный вызов `Итог()`. Результат содержит строку, UUID, ревизию и хеш вызывающего модуля. Это возможная связь по имени, переменная тоже может называться `Итоги`.

Сервер сверяет имя `Итоги` с UUID общего модуля в проверенном описании конфигурации. Если в `Печать` есть одноимённый параметр, в результатах появится `receiver_conflict` со значением `parameter`. Вызов останется в общем списке, но не попадёт в `metadata_candidates`. Эти признаки помогают проверить возможную связь. Для проверки алгоритма без 1С запустите `cargo test --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked incoming_`.

Для запуска примеров достаточно Rust на Windows x64. Первая команда проверяет границы контекста, вторая — поиск по нескольким модулям, устаревшие снимки и подмену сеанса. В тестах используются искусственные данные и имитация ответов редактора.

```powershell
cargo test --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked bounded_context
cargo test --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked incoming_
```

[Режимы работы и подготовка пакета макетов](components/designer-mcp-rs/README.md) · [Пример пакета на Rust](components/designer-mcp-rs/tests/stdio/template_batch.rs)

## Первый запуск — разобрать учебную форму

Понадобятся Windows x64, Rust с Cargo и компоновщик для выбранной платформы. В PowerShell из корня проекта соберите сервер и запустите автономные тесты.

```powershell
cargo build --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked
cargo test --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked
cargo run --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked --example inspect_form
```

Последняя команда запускает [пример на Rust](components/designer-mcp-rs/examples/inspect_form.rs). Он создаёт временный профиль только для одного XML, запускает сервер, отправляет запрос MCP и проверяет ответ. Вы увидите **Параметры → Период**. Устанавливать клиент 1С или подключать модель не нужно.

## Как подключить свой MCP-клиент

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

## Как проверить изменение макета отчёта

В режиме `--report-template` можно проверить существующий табличный документ или схему компоновки данных. Сервер сверяет имена и UUID отчёта и макета, проверяет структуру XML и показывает, что попадёт в план. В него входит только выбранный макет. План хранится в памяти процесса. Он не подтверждает состояние рабочей базы и не даёт разрешения на запись.

Запустите [примеры с искусственными файлами](components/designer-mcp-rs/tests/stdio/templates.rs) без 1С и MCP-клиента. Для своих XML следуйте [инструкции по профилю](components/designer-mcp-rs/README.md).

```powershell
cargo test --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked --test stdio templates::
```

## Экспериментальные функции для учебных стендов

В режиме `--owned-editor` команда [designer_session_identity](components/designer-mcp-rs/README.md#проверка-своего-сеанса-конфигуратора) проверяет уже запущенный учебный Конфигуратор. Указанный номер процесса только фильтрует результат. Подтверждение не разрешает запись. Для живой проверки нужен отдельный стенд.

Для группы модулей в учебной FileDB доступна [сверка после потери ответа](components/designer-mcp-rs/README.md#сверка-после-потери-ответа-при-применении-модулей). При полной квитанции и совпадении обоих источников сервер может завершить локальный журнал без повторной записи в 1С.

Для запуска платформы проверьте [папки Windows](components/designer-mcp-rs/README.md#проверка-папок-windows-перед-запуском-1с) в окружении сервера. При отказе `PLATFORM_ENV_TEMP` передайте путь к существующей временной папке в переменной `TEMP`. Системный PATH менять не требуется.

Клиент Rust может [сверить завершённый сеанс с исходным планом](components/designer-mcp-rs/README.md#сверка-после-штатного-выхода) через `Preflight::review_exit`. Тесты формата работают без 1С. Для полной проверки нужны свидетельства уже закрытого учебного сеанса 8.3.18.1208 x86.

| Режим | Что проверяет |
|---|---|
| `--saved-modules` | Читает выбранный модуль из сохранённой конфигурации или конфигурации базы данных. Источник задаётся явно. |
| `--live-modules` | Работает с проверенным снимком текста редактора. Сам снимок не доказывает, что текст с тех пор не изменился. |
| `--live-change` | Одна согласованная правка общего модуля в памяти с проверкой исходного текста и независимым чтением результата. |

[Справочник режимов](components/designer-mcp-rs/README.md) описывает также отдельный анализ синтаксиса BSL. Он требует дополнительной сборки с внешним парсером.

## Совместимость и ограничения

- Сервер собирается для Windows x64. Для 1С 8.3.27.1859 развиваем только x64. Проверка файлов клиента доступна. Чтение и правка в открытом редакторе этой версии пока не подтверждены. Старый учебный стенд использует 8.3.18.1208 x86.
- Специальные режимы работы с учебной базой, хранилищем и несохранённым текстом требуют дополнительных локальных компонентов. Платформа 1С, DLL редактора, внешний транспорт и готовые профили в этот репозиторий не входят. Не используйте эти режимы на рабочих базах.
- Сохранение конфигурации, обновление базы и помещение в хранилище являются отдельными операциями. Сверяйте владельца и исходный текст. При неизвестном результате сначала установите исход операции.

[Справочник режимов](components/designer-mcp-rs/README.md) · [Как предложить изменение](CONTRIBUTING.md) · [MIT](LICENSE)
