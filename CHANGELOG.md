# История изменений / Changelog

## 2027-01-02

- [Разбор сохранённого замера 1С](GUIDE.md#как-прочитать-замер-производительности-1с) доступен без базы и отладчика. Команда `read_performance_file` сортирует строки по собственному времени и фильтрует их по модулю и контексту. Пример Cargo создаёт искусственную запись. В трёх учебных файлах клиента 8.3.18.1208 совпали все 66 строк. Запись нового замера и серверный сценарий в живой 1С этим примером не проверяются.

- [Получение последней версии с сохранением захвата](components/designer-mcp-rs/README.md#получение-последней-версии-с-сохранением-захвата) проверено на двух парах файловых баз 8.3.18.1208 x86. На каждой изменился только общий модуль. На третьей паре проверка отклонила чужой захват, лишний файл и подмену текста. Для получения нужен отдельный стенд. В чистом клоне без 1С доступны тесты разрешения и неполного журнала.

- В отдельном профиле [проверки расширения](components/designer-mcp-rs/README.md#как-проверить-применение-расширения) Rust загрузил и применил контрольное обновление GapsCfe на учебной базе 8.3.18.1208 x86. Отдельный клиент подтвердил версию 2.0.0 и результат функции. Проверка статуса повторно сверяет журнал и базу без запуска 1С. Из клона доступны тесты разрешений и формата ответа клиента.

- На отдельном стенде 8.3.18.1208 x86 сервер [проверяет версию расширения в базе](components/designer-mcp-rs/README.md#какая-версия-расширения-действует-в-базе). После загрузки показал действующую 1.0.0 и ожидающую 2.0.0. После обновления базы клиент 1С подтвердил 2.0.0. В чистом клоне доступны тесты формата записи и ограничений чтения без 1С.

- Добавлены [установка через агента](docs/editor.md) и проверка установленного сервера по MCP. Из чистого клона доступны проверка XML формы и автономные тесты библиотек редактора. Библиотека 8.3.18.1208 x86 ограничена двумя искусственными общими модулями. Для 8.3.27.1859 x64 добавлены проверка выбора, чтение и подготовка обратимого изменения на тестовых объектах. Для работы в Конфигураторе требуются отдельный владелец сеанса и транспорт. Живая правка на 8.3.27 пока не подтверждена.

- Добавлено сравнение двух учебных CFE 8.3.18 с одним общим модулем. Команда `compare_configuration_extensions` проверяет внутренний индекс, версии и изменённые строки BSL без запуска платформы. Для [тестов](components/designer-mcp-rs/README.md#как-сравнить-два-расширения-без-запуска-1с) достаточно Rust на Windows x64. Установка расширений в этот режим не входит.

- Added `apply_and_test_scheduled_job` for one synthetic predefined job on an isolated 8.3.18.1208 x86 FileDB. Two independent Rust readers check the counter before and after the thin client. The client observes one enabled job at a 15-second interval. Review uses the recorded result without launching 1C again.

- Added a zero-based event subscription fixture with grant version 3. Its receipt includes the control and trigger observations, native command results and checked scope. Version 2 retains its original one-to-two counter check. The offline suite checks grant isolation. Live writes require a dedicated 8.3.18.1208 x86 training FileDB.

- Added `apply_and_test_event_subscription` for one synthetic XML 2.11 handler change. It checks a control write before loading and a trigger write after updating, then verifies each result through a fresh connection. Receipt review never replays a write. Offline tests run without the separate 8.3.18.1208 x86 fixture.

- Added `apply_and_test_role` for one unbound 8.3.18.1208 x86 training FileDB. It verifies a two-file XML delta, checks one query with two users through an isolated Rust worker and supports receipt review without replay. Offline tests cover policy, authority and incomplete receipts. Live checks require an external fixture.

- Added `apply_boolean_constant_from_plan` for two-client 8.3.18.1208 x86 training pairs. The host must authorize the configuration root separately and supply an exact capture receipt. Loading stops before database update. A second call verifies the pending registration and role rights before updating. Status remains available for an interrupted operation when its original input is missing.

- Added `prepare_boolean_constant_from_plan` and a read-only `operation_status` profile. A separately pinned host policy controls role changes. The test suite covers synthetic XML 2.11 and 2.20 without 1C. Native verification reads only the configuration root and roles on a dedicated 8.3.18.1208 x86 training database. This profile cannot deploy the package.

- Added `prepare_document_tabular_section` and the offline `prepare_section` example. The example creates synthetic XML, checks the package in another process and prints the output path. The referenced catalog stays outside the package.
- Added `apply_document_tabular_section` for an isolated 8.3.18.1208 x86 training pair with verified document capture. The pending comparison must show exactly the new section and its field. XML 2.20 has synthetic preparation tests only.

### Захват родителей / Parent capture

- Добавлен отдельный захват родителей для трёх видов пакетов свойств на учебной паре. Сервер сверяет владельцев и сохранённый состав, сохраняет результат для чтения без 1С и требует квитанцию при загрузке.
- Added a separate parent capture profile for the three property change packages on a training pair. The server verifies ownership and saved inputs, retains a result for offline inspection and requires the receipt for loading.

### Применение свойств объектов / Applying object property changes

- Добавлены применение трёх видов пакетов и завершение обновления по квитанции. Проверены на закрытых учебных парах 8.3.18.1208 x86. В чистом клоне можно проверить отказы и обработку незавершённых операций без 1С.
- Added three property package applications and a separate receipt-bound update. Live checks used closed 8.3.18.1208 x86 training pairs. Offline tests exercise refusals and interrupted operations without 1C.

### Свойства объектов и состав подсистемы / Object properties and subsystem membership

- Добавлены три команды подготовки и проверка пакета после потери ответа. В чистом клоне тесты работают с искусственными XML 2.11 и 2.20. Точечное чтение проверено отдельно на учебной FileDB 8.3.18.1208 x86. Загрузка пакета не выполняется.
- Added three preparation tools and read-only bundle verification after a lost response. Clean checkout tests use synthetic XML 2.11 and 2.20. Scoped reads were checked separately on a training FileDB running 8.3.18.1208 x86. The tools do not import the candidate.

### Обновление учебной базы / Training database update

- Добавлены `apply_nested_form_creation` и `finish_loaded_nested_form_creation`. Для проверки загрузки нужны две учебные базы 1С. Тесты разрешений и прерванной записи доступны в чистом клоне.
- The new lab profile verifies the saved and applied form independently. A verified load-only receipt allows an update without a second import. A partial journal blocks further writes.

### Новая форма справочника / New catalog form

- Добавлены локальный план, подготовка и повторная проверка четырёх файлов основной формы существующего справочника. В тестах из чистого клона используются искусственные XML. Проверка загрузки требует отдельной базы 1С.
- Prepare and recheck a four-file default form package offline. Existing forms stay outside the package. A partial output requires review. Import testing requires a separate 1C lab.

### Получение формы отчёта / Receiving a report form

- Добавлены проверка подключённой второй базы и отдельная команда `get_report_version` для получения отчёта и новой формы в учебном хранилище. При обрыве доступен журнал `operation_status`.
- A separate grant enables a one-shot, nonrecursive update of the second training FileDB. An interrupted update keeps its journal across restarts.

### Проверка отчёта в FileDB / Report verification in a closed FileDB

- Сверка перед захватом связывает исходные файлы с квитанцией помещения и сохранёнными ресурсами учебной FileDB. Повторная проверка перед сохранением требует подтверждённого владельца.
- The staging profile checks the previous commit and current saved resources. A completed save and an uncertain operation return distinct diagnostics.

### Регистрация отчёта перед добавлением формы / Report registration before adding a form

- Добавлена проверка отдельного снимка `savedParent` в плане из пяти файлов. Отсутствие новой формы ожидаемо. Повреждённое описание, расхождение UUID и лишние файлы блокируют план.
- Added `reconcile_saved_report` for explicitly pinned parent snapshots. A stale dump index cannot expand the capture list to the configuration root.

### Чтение после изменения разметки / Reading after a layout-only edit

- Исправлен ложный отказ `SAVED_PAIR_DRIFT` при чтении одинакового BSL после помещения формы по плану. Сверяются оба полных ресурса формы и подтверждение изменения разметки. Проверка на двух учебных парах требует 1С 8.3.18 x86 при создании стенда.
- Identical module text no longer blocks reading a verified layout-only commit. Offline tests reject substituted resources and missing layout evidence. Legacy grants retain their original requirements.

### Одна форма в учебном хранилище / One reviewed form in a training repository

- План одной существующей формы отчёта связан с проверкой захвата, сохранением, помещением и получением вторым пользователем. На искусственной паре 8.3.18 x86 подтверждены изменение XML и BSL в одной версии и отказ при чужом захвате. Для проверки правил без платформы доступны тесты `repository::actions`.
- The optional `reviewedPlan` binds each separately authorized action to the same form plan and full resource checks. Offline tests cover drift, extra files and mismatched grants. End-to-end verification requires a dedicated two-user training repository.

### Применение плана форм / Applying a form plan

- Отдельный профиль `rust-managed-form-deployment-v1` применяет один план существующих управляемых форм на искусственной FileDB 8.3.18.1208 x86. На стенде проверены правка разметки документа и правка модуля формы отчёта в одном пакете. Локальные тесты проверяют состав, привязку плана и отказ при подмене файлов.
- A dedicated training profile can save and update a reviewed managed form batch. The isolated test covered a layout-only edit and a module-only edit together. Offline tests verify scope and reject drift. Platform acceptance requires a separate FileDB.

### План изменений управляемых форм / Managed form planning

В локальном профиле можно запланировать точный список файлов и в другом процессе подготовить пакет из 1–32 существующих форм. Проверки подмены плана, незаявленных изменений и состава пакета доступны из чистого клона.

The managed forms profile now supports a durable local plan and a separate batch preparation step. Tests cover both XML versions, input drift, extra files and read-only review without 1C.

### Чтение двух версий модуля формы / Read both form revisions

После помещения существующей формы в учебное хранилище можно сравнить текст в сохранённой конфигурации и в применённой базе первого клиента. Поиск процедур повторно сверяет исходник. Правила проверяются на искусственных примерах, для чтения нужен закрытый стенд 8.3.18 с двумя версиями.

The read-only committed profile now supports a managed report form. Both revisions are checked against repository resources. Symbol and context queries revalidate the observed source. Live fixture checks require a separate training pair.

### Получение формы вторым пользователем / Receive a managed form

В учебной паре 8.3.18 второй пользователь может получить одну существующую форму отчёта по квитанции версии 2. Сервер сверяет разметку и текст в обеих копиях, привязку пользователей и свободного родителя. Получение требует отдельного разрешения. Проверки правил работают без 1С, операция требует отдельного стенда.

The second user of an isolated 8.3.18 training pair can receive one existing report form with a version 2 receipt. The server verifies both client bindings, the free parent, layout and module contents. Get requires separate permission. Offline tests cover the rules. Actual transfers require a dedicated fixture.

## 2027-01-01

### Модуль формы отчёта в учебном хранилище / Report form module in a training repository

В режиме `managedReportForm` сервер проверяет связь существующей формы с отчётом и сохраняет только её модуль. Захват и помещение ограничены одним UUID. Проверка версии сверяет архивное описание формы и новый внешний ресурс с сохранённой конфигурацией. Отдельная учебная пара 8.3.18 нужна для операций с хранилищем. Проверки правил запускаются из чистого клона.

The `managedReportForm` profile binds a single existing form to its parent report. Capture, save and commit have separate grants. Version verification checks both the archived descriptor and the changed resource against the saved configuration. Offline tests run from a clean clone. Repository operations require a separate 8.3.18 training pair.

### Применение модулей на учебной базе / Isolated module application

Отдельный профиль v4 поддерживает применение изменений модулей форм, объектов и веб-сервиса. Неизменные файлы для загрузки управляемой формы сверяются с исходным снимком. Профиль v3 остаётся доступен только для подготовки. Автономные тесты не требуют 1С, для запуска платформы нужен отдельный стенд.

The opt-in v4 profile verifies the import dependencies, pending changes and stored module text. Application and readback use the same verified body paths. Existing permissions are unchanged.

### Проверка перед сохранением / Module preflight

Добавлен отдельный режим проверки пакетов модулей всех 13 видов учебной базы. Сервер сверяет точный состав файлов и выделяет только изменяемые тела. Режим не разрешает запись. В автономных тестах используются искусственные файлы, для проверки чтения из 1С нужен отдельный стенд.

The preparation-only profile checks sealed module bundles before and after a scoped Main read. Existing write permissions do not extend to the new profile. Windows unit tests run without 1C.

### Модули обычных форм и веб-сервисов / Ordinary form and web service modules

Добавлены локальная подготовка и отдельная проверка от 1 до 32 модулей. Для обычных форм проверяется побайтовая обратимость подстановки. Поддержка ограничена XML 2.11 и конкретной раскладкой Form.bin. Тесты из клона используют искусственные данные, проверка загрузки требует отдельного стенда.

Prepare and verify mixed batches of existing modules without changing descriptors. The ordinary form writer checks byte-for-byte reversibility. Synthetic tests run without 1C. Platform acceptance needs a separate fixture.

### Локальные пакеты управляемых форм / Local managed form bundles

Добавлены подготовка и повторная проверка от 1 до 32 существующих управляемых форм. Поддерживаются XML 2.11 и 2.20 по отдельности. Родители служат для сверки и не входят в пакет.

Prepare and verify existing managed forms from pinned files. XML 2.11 and 2.20 must stay in separate bundles. No live platform access.

### Каталог подготовки пакетов / Package preparation catalogue

С параметром `--require-runtime-sha256` доступна команда `prepared_capabilities`. Поддержанные типы берутся из правил подготовки существующих модулей и XML-макетов. Проверка не требует платформы 1С и не разрешает запись.

Pinned builds expose `prepared_capabilities` and the matching catalogue digest in `runtime_identity`. Both calls recheck the executable. No live session or database is required.

### Сверка результата применения модулей / Module deployment recovery

Команды `inspect_mixed_package_readback` и `reconcile_mixed_package_readback` проверяют завершённое применение модулей и восстанавливают недостающую запись индекса. Нужна отдельная учебная FileDB без хранилища. При неизвестном результате `databaseApplied` возвращает `null`.

The isolated FileDB v2 profile can verify a completed module deployment and index an existing terminal receipt after an interruption. Partial evidence leaves the operation unresolved. An unknown database outcome is reported as `null`.

### Проверка своего сеанса / Owned session identity

Добавлена команда `designer_session_identity` для запущенного сервером учебного Конфигуратора. Проверка не открывает сторонние процессы и не даёт разрешения на правку.

The owned FileDB editor can now report fresh session identity. An unresolved write or missing evidence prevents confirmation. The command does not attach to an editor or inspect unsaved text.

### Проверка окружения перед запуском / Platform launch checks

Перед новой операцией с запуском 1С сервер проверяет системные папки Windows. В сообщении об ошибке указана переменная с недоступным путём. Для чтения сохранённых модулей и проверки статуса прежних операций запускать 1С не требуется.

The server checks Windows folders before reserving new work and again when building the child environment. Existing unknown outcomes remain protected. The environment tests run without 1C.

### Сверка закрытого сеанса / Closed session review

Владелец учебного сеанса может проверить исходный допуск, квитанцию закрытия, возврат 13 модулей и результат проверки 30 сохранённых файлов через `Preflight::review_exit`. Тесты формата доступны в чистом клоне без 1С.

The Windows client now binds the original approval to the closure receipt and the read-only server review. Full verification requires a closed lab session. No retry or save is authorized.

### Проверка команд управляемой формы / Managed form command inspection

Для `inspect_form_layout` доступен параметр `check_commands`. Сервер связывает кнопку с командой, действием и объявлением процедуры в отдельно разрешённом модуле. На Windows проверку можно запустить без 1С. Для модуля нужны `moduleSha256` в профиле и `expected_module_sha256` в запросе. Проверка файлов не подтверждает работу с открытой формой 8.3.27.1859 x64.

The optional managed-form check distinguishes missing or ambiguous commands, missing actions and unavailable BSL from a missing procedure. It uses separately pinned files and never executes the module.

### Проверка состава до старта / Pre-launch scope verification

`--plan-assigned-bootstrap` за один вызов проверяет набор из 13 модулей и возвращает состав вместе с контрольной суммой допуска. Клиент на Windows сверяет ответ через `assigned::Preflight::verify`. Тесты работают из чистого клона. Для проверки реальной установки требуется подготовленная учебная база 8.3.18.1208 x86. Работа с открытым редактором 8.3.27.1859 x64 пока не подтверждена.

The new check returns the same targets used for the approval. The Rust client verifies the complete response against independent owner inputs. The command starts neither a helper nor an editor. The synthetic test needs no 1C installation.

### Версия файлового хранилища / Local repository head

В режиме `--repository-head` Rust читает последнюю версию закрытого учебного хранилища. Для повторного запроса доступен сохранённый результат. Журнал можно проверить из чистого клона. Для чтения настоящих файлов нужен отдельный стенд 8.3.18.1208 x86. Проверка 8.3.27.1859 x64 остаётся открытой.

The new mode reads a closed lab repository once per request key. Status and replay use the original receipt. Journal tests run without 1C. Native observations require a separately provisioned lab.

### Проверка перед запуском / Preflight approval

На Windows x64 добавлены `--check-assigned-bootstrap` и `Session::bind_prepared`. Владелец заранее проверяет установку и состав учебного редактора. Клиент сверяет запуск и удерживает проверенные файлы до завершения сеанса. Из чистого клона доступны тесты на моделируемых данных и локальных файлах. Открытие настоящего редактора требует отдельного стенда 8.3.18.1208 x86. Проверка 8.3.27.1859 x64 остаётся отдельной задачей.

The Windows client can bind an assigned session to a preflight result obtained before starting the editor. File and model tests run without 1C. A live session still needs the separately provisioned lab and its trusted helper.

### Подключения одного редактора / Single-editor session

Библиотека Rust сверяет три последовательных подключения с проверенным сеансом редактора, разрешениями и квитанциями сервера. При ошибке серия останавливается. Тесты на Windows x64 используют локальные процессы. Настоящий редактор требует отдельного учебного стенда и внешнего помощника.

The Rust client now verifies three consecutive handoffs against one pinned editor session and the server receipts. An error stops the series. Windows tests use local child processes. Live editor access still requires a separate installation and helper.

### Клиент локальных каналов / Local channel client

В библиотеку Rust добавлен клиент `--assigned-stdio`. На Windows x64 проверены три назначения помощника, подмена разрешения, потеря ответа и отказ при занятом помощнике. Для этих тестов 1С не требуется. Запуск помощника редактора остаётся обязанностью владельца стенда.

The new Rust client for `--assigned-stdio` checks one-time grants and process identities. Windows tests cover three handoffs, a wrong grant, a busy helper and a lost reply. The editor helper factory remains external.

### Проверка файла сервера / Server executable identity

Добавлен параметр `--require-runtime-sha256` для запуска MCP с проверкой ожидаемой сборки. Команда `runtime_identity` в этом режиме повторно проверяет файл сервера. Для тестов достаточно Windows x64, установка 1С не требуется.

Use the optional stdio prefix `--require-runtime-sha256` to check a trusted server digest before opening a profile. The read-only `runtime_identity` tool rechecks the executable and identifies the process. The tests run on Windows x64 without 1C.

### Контекст после обновления / Context after a group update

В `--saved-modules` добавлен профиль `--applied-modules`. Он проверяет результат применения и актуальные тексты перед чтением или поиском. На учебной FileDB 8.3.18 x86 проверены оба источника для 13 модулей. Тесты аргументов и привязки квитанции работают без 1С.

Use `--saved-modules` with `--applied-modules` to read or search after a verified group update. The reader checks the application receipt and current source bytes. Both saved views were tested for 13 modules on an isolated 8.3.18 x86 FileDB. Argument and receipt binding tests run without 1C.

### Применение группы модулей / Apply a module group

В профиле `rust-module-deployment-v2` команда `apply_mixed_package` сохраняет выбранные тела BSL и отдельно обновляет БД на собственном учебном стенде. Нужны оба разрешения. Проверены два модуля на 8.3.18 x86. Профиль v1 остаётся доступным только для подготовки. Для проверки результата используйте `mixed_package_status` с ключом применения.

The `rust-module-deployment-v2` profile adds `apply_mixed_package` for one selected save and a separately verified ordinary database update. Both permissions are required. The test covered a common module and a document object module on an isolated 8.3.18 x86 FileDB. The v1 profile remains preparation-only. Use the application key with `mixed_package_status` to check the outcome.

### Совместная подготовка модулей / Existing module groups

Команда `prepare_existing_module_deployment` на отдельной учебной FileDB проверяет выбранные общие модули и модули объектов документов по сохранённой конфигурации. Команда `mixed_package_status` читает результат без запуска 1С. Тесты формата пакетов доступны из чистого клона. Проверен стенд 8.3.18 x86. Применение коллекции и приёмка 8.3.27 x64 ещё предстоят.

On an isolated FileDB, `prepare_existing_module_deployment` checks common modules and document object modules against a fresh saved selection. Use `mixed_package_status` to read the recorded result without launching Designer. Package validation tests run from a clean clone. The fixture used 8.3.18 x86. Applying the group and verifying 8.3.27 x64 are pending.

### Сохранение общего модуля / Common module save

Режим `rust-common-bundle-v2` проверяет пакет BSL перед сохранением и обновлением базы. Каждое действие требует отдельного разрешения. Проверку пакета и защиту файлов можно проверить из чистого клона без 1С. Сохранение и обновление проверены на отдельной учебной FileDB 8.3.18 x86. Проверка 8.3.27 x64 ещё предстоит.

The optional `rust-common-bundle-v2` mode verifies a single offline BSL package before each separately authorized step. A standalone test checks file protection and rejects byte drift. Saving and updating require an isolated FileDB, tested on 8.3.18 x86. Verification on 8.3.27 x64 is pending.

### Индекс вызовов BSL / BSL caller index

Контекст сохранённого текста и редактора использует индекс вызовов каждого модуля. В `saved_refresh_observed` можно выбрать до четырёх модулей по прежним хешам и ревизиям. Из чистого клона доступны тесты точечного обновления и ограничений поиска. Для проверки на сохранённой конфигурации нужен отдельный стенд.

Saved and live context look up callers in a per-module reverse index. The optional `targets` argument of `saved_refresh_observed` pins up to four previous observations. Selective refresh and traversal limits have standalone tests. Reading a saved configuration requires a separate fixture.

### Пакеты BSL / BSL module bundles

Режимы `--bsl-modules` и `--review-bsl-modules` готовят и проверяют локальные пакеты для общих модулей, модулей объектов, менеджеров и наборов записей. Из чистого клона можно проверить одиночные изменения и пакеты до 32 модулей. Подключение к базе и применение изменений остаются отдельными этапами.

Prepare and verify pinned local BSL bundles with the standalone Rust server. The stdio tests cover individual changes, batches and verification after restart without 1C. Database checks and deployment are separate.

### Проверка разрешений помощника / Helper assignments

В режиме `--assigned-stdio` сервер выдаёт одно разрешение на каждое из трёх подключений, проверяет ответ и при закрытии сопоставляет разрешения с журналом. Для испытания редактора 8.3.18.1208 x86 по-прежнему нужен внешний запуск помощника. Тесты разрешений доступны без 1С.

The server issues one grant per connection in the prepared editor fixture, verifies the response and reconciles the grants against the session log. The 8.3.18.1208 x86 editor still uses an external helper factory. Grant tests run without 1C.

### Каналы учебного редактора / Local editor channels

В режиме `--local-stdio` Rust создаёт три пары каналов, проверяет владельца и пробный обмен до запуска учебного редактора. Передача шести дополнительных дескрипторов не требуется. Тесты каналов доступны без 1С. Для редактора нужен отдельный стенд 8.3.18.1208 x86 с внешним клиентом.

Rust now offers three local pipe pairs with peer and round-trip checks before the laboratory editor starts. No extra inherited handles are required in this mode. Pipe tests run without 1C. A live trial still requires the separate 8.3.18.1208 x86 fixture and broker.

### Проверка сохранённого XML / Report content verification

- Rust сравнивает прочитанный пакет с предложенными свойствами, формой и макетами до разрешения помещения. В чистом клоне тесты сравнения работают без 1С.
- Staged commits require a verified content comparison. XML defaults are limited to tested shapes on the isolated 8.3.18.1208 x86 fixture. Text resources must match byte for byte.

### Захват и сохранение отчёта / Isolated report staging

- На учебном стенде Rust отдельно захватывает существующего родителя и сохраняет выбранный пакет. Для помещения требуется отдельное разрешение. Тесты прерывания можно запустить без 1С.
- Rust can capture the existing parent and save the selected package on an isolated 8.3.18.1208 x86 fixture. Commit requires a separate grant. Offline tests cover interrupted actions across restarts.

### Помещение учебного отчёта / Isolated report commit

- [Отдельный профиль записи](components/designer-mcp-rs/README.md) для учебной FileDB 8.3.18.1208. Rust сверяет выбранные XML и BSL, запускает одно помещение и проверяет результат. Проверки без платформы доступны в обычном наборе тестов. Обе версии с настоящим Конфигуратором требуют отдельного стенда.
- An explicit lab grant enables `commit_repository` for two synthetic report cases. Use `operation_status` after a disconnect. An incomplete claim blocks another launch. Default and preparation-only profiles cannot write.

### Подготовка помещения отчёта / Report commit preparation

- [Как подготовить локальный план](components/designer-mcp-rs/README.md) для отчёта с двумя макетами или для новой управляемой формы. Rust сверяет захват, предыдущую версию, новые UUID и содержимое сохранённых ресурсов.
- The optional preparation profile adds `prepare_repository_commit` for two closed lab fixtures. It checks the existing parent's capture and rejects previously used child IDs. This profile has no commit command.

### Содержимое отчёта / Saved report resources

- `verify_report_version` сверяет с сохранённой конфигурацией данные обоих макетов или новой формы, включая разметку и модуль. [Условия проверки и контрольные суммы](components/designer-mcp-rs/README.md).
- The read-only verifier compares selected saved Main descriptors and binary resources with the latest exercise version. Optional startup hashes bind the exact set. Exported XML equivalence remains unverified.

### Проверка версии отчёта / Report version verification

- [Как проверить состав версии и текст BSL](components/designer-mcp-rs/README.md) для учебного отчёта с двумя макетами или с новой управляемой формой. Проверка доступна только с отдельным профилем истории.
- Read-only verification checks the exact latest exercise version, released captures and BSL bytes. It neither commits changes nor certifies XML equivalence.

### Запуск учебного сеанса / Supervised fixture startup

- Rust проверяет установку и подготовленную базу, формирует профиль и запускает свой контролирующий процесс один раз. [Как проверить без 1С и что требуется для стенда](components/designer-mcp-rs/README.md).
- Rust derives a one-shot launch profile and starts its own supervisor for the prepared 13-module fixture. The external helper factory is still required. Offline tests run without 1C.

### Цепочки вызовов BSL / BSL caller graph

- В `saved_get_context` и `live_get_context` доступен необязательный [обход вызывающих методов](components/designer-mcp-rs/README.md) через `incoming.max_depth` от 1 до 4. Только текущие снимки. У каждого узла есть ревизия. Проверки циклов, лимитов и устаревших данных запускаются без 1С через `incoming_graph_`.
- Opt into a bounded caller graph over current snapshots with `incoming.max_depth` (1–4). Edges are lexical candidates. Responses identify source revisions, missing coverage and traversal limits. No extra reads or writes.

### План отчёта / Report placement planning

- [Два локальных пакета](components/designer-mcp-rs/README.md) позволяют проверить новую форму отчёта или новый отчёт с двумя макетами. Сервер повторно сверяет состав по `operationId` в одном процессе. Захват и помещение не выполняются. В руководстве также указаны границы встроенного контекста BSL.
- Compare two pinned local packages for a new report form or a new report with two templates. Recheck the plan in the same process with `capture_requirements`. No repository access or writes. The guide also covers built-in BSL context and optional tools.

### Проверка анализатора BSL / BSL analyzer verification

- Сервер проверяет SHA-256 анализатора блоками по 32 КиБ. При изменении размера, ошибке чтения или несовпадении суммы запуск запрещён. Автономные тесты — `image_stream_`. Анализатор поставляется отдельно.
- The server checks the analyzer SHA-256 in 32 KiB blocks. A length mismatch, read error or wrong digest prevents launch. Run `image_stream_` without an analyzer or 1C. The analyzer is separate.

### Подтверждения обмена с редактором / Editor transport receipts

- В памяти каждое подтверждение занимает 144 байта. Формат JSON и порядок полей сохранены. Тесты `frame_proofs_` работают без 1С. Сквозная проверка в редакторе требует отдельного стенда.
- Each receipt takes 144 bytes in memory. JSON format and field order are unchanged. Run `frame_proofs_` without 1C. End-to-end editor tests require a separate fixture.

## 2026-12-31

### Проверка исходников редактора / Editor source verification

- Сервер и служба сеанса удерживают файлы открытыми на время одной сверки и повторно проверяют их имена перед закрытием. Тесты `live_sources_` работают на Windows без 1С. Работа с редактором требует отдельного стенда.
- The server and supervisor hold source files for one check at a time and revalidate file identities before release. The `live_sources_` tests run on Windows without 1C. Editor integration requires a separate fixture.

### Проверка имени общего модуля / Common module name checks

- Поиск входящих вызовов сверяет имя с UUID общего модуля и отмечает возможные совпадения с переменными и параметрами. Тесты `incoming_` доступны без 1С. Чтение реальных метаданных требует отдельного стенда.
- Incoming call search checks the name against the pinned module descriptor and flags potential receiver conflicts. Offline tests cover lexical matching and session renewal. Reading a real configuration requires a separate fixture.

### Поиск вызовов между модулями / Cross-module caller search

- Параметр `incoming` в `saved_get_context` и `live_get_context` ищет явные вызовы экспортного метода по прочитанным модулям. Сохранённые модули и снимки редактора проверяются раздельно. Команды возвращают возможные связи и число пропущенных модулей. Новые [примеры](README.md) работают без 1С.
- Opt in to lexical caller search across fresh observations. Results identify each source version, show partial coverage and exclude snapshots superseded by a confirmed edit. The [examples](README.en.md) use synthetic modules.

### Контекст BSL и пакеты макетов / BSL context and template batches

- Добавлены проверка 1–32 существующих XML-макетов, сохранение локального пакета по явной настройке и независимая проверка после перезапуска. В README появились примеры уже доступного поиска по BSL и его ограничения.
- Added offline XML template batches, opt-in local output and read-only review after restart. The README now demonstrates the scope of existing BSL context queries.

### Макеты отчётов / Report templates

- Добавлена двухэтапная подготовка изменения существующего макета отчёта в памяти Rust MCP. Поддержаны табличные документы и схемы компоновки данных. [Примеры](components/designer-mcp-rs/tests/stdio/templates.rs) проверяют ошибки в XML, смену процесса и подмену исходников.
- The new offline profile checks two snapshots of an existing report template and plans a body-only change in memory. Try it without 1C using the [English instructions](README.en.md).

### Редактор и формы / Editor and forms

- Добавлен [запускаемый пример MCP на Rust](components/designer-mcp-rs/examples/inspect_form.rs). Он проверяет вложенность поля в учебном XML без установленной 1С.
- В учебных режимах разделены сохранённый текст, конфигурация базы данных и снимок редактора. Добавлены проверки владельца, исходного текста и результата одной правки общего модуля в памяти.
- Добавлен отдельный обработчик синтаксиса BSL. Для сборки нужен внешний парсер. Основной сервер собирается независимо.
- Для 8.3.27.1859 целевая архитектура — x64. Проверка файлов клиента доступна. Подключение к редактору ещё предстоит подтвердить.

### English summary

The [quick start](README.en.md) now runs a real MCP client against a synthetic form. Experimental profiles separate saved modules, database modules and editor snapshots. A single in-memory change to a common module has ownership, source and readback checks. The optional BSL syntax worker builds separately. Live editor access on 8.3.27.1859 x64 is pending verification.

## [Первая открытая версия / Initial public snapshot](https://github.com/yolatherola/1c-designer-mcp-rs/commit/07e041f8fdb2047db8f01d9fcadff27caeb7039f)

Локальный сервер MCP, разбор, сравнение и HTML-схемы форм 1С. Local MCP server with form inspection, comparison and HTML previews.
