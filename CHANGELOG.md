# История изменений / Changelog

## 2026-12-31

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
