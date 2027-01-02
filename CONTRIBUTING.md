# Как предложить изменение

Покажите новую возможность в её группе на [схеме](docs/capabilities.svg) и в блоке «Новое» на [главной](README.md). Опишите результат на одном примере и уточните, нужен ли стенд. Сохраните обзор остальных направлений. Детали добавьте в [справочник](GUIDE.md) и [историю изменений](CHANGELOG.md). Для автоматизации есть [памятка для агентов](AGENTS.md).

Идеи, вопросы и отчёты об ошибках принимаем в [Issues](https://github.com/yolatherola/1c-designer-mcp-rs/issues) на русском и английском. Помочь можно и без программирования. Например, пришлите небольшой искусственный XML, который разбирается неверно, и опишите ожидаемое дерево элементов.

Для ошибки укажите версию Windows, версию и разрядность клиента 1С, команду MCP, ожидаемый результат и фактический код ответа. Для воспроизведения подойдёт минимальный придуманный пример. Не прикладывайте базы, адреса серверов, токены, имена пользователей, рабочие журналы или выгрузки.

Создайте ветку от `main`, добавьте небольшой тест и запустите в `components/designer-mcp-rs` команду `cargo test --release --locked` на Windows x64. В pull request опишите сценарий, границы проверки и влияние на совместимость. Для команды записи проверьте отказ при смене владельца и расхождении исходника. При неизвестном результате повторять запись нельзя.

Проверки с пометкой `ignored` требуют дополнительных компонентов или локальных искусственных стендов. Для изменений разбора форм запустите также пример из [инструкции](README.md). Работа с реальными данными для участия не требуется.

Код проекта распространяется под [лицензией MIT](LICENSE). Указывайте происхождение сторонних фрагментов и их условия распространения.

## Contributing in English

Open an [issue](https://github.com/yolatherola/1c-designer-mcp-rs/issues) in English or Russian. Include the Windows and 1C versions if relevant, a minimal synthetic input, what you expected and the actual response code. Keep credentials, business data, logs and real databases out of issues and patches.

Branch from `main`, add a regression test and follow the [quick start](README.en.md). Describe the compatibility impact and what you tested in your pull request. Changes to editing must reject stale text and ownership changes. Never retry a write with an unknown outcome. Document the origin and license of third-party code. The project uses the [MIT license](LICENSE).
