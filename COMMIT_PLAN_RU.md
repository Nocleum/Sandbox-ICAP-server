# План разработки и последовательность Git-коммитов

Ниже приведён рекомендуемый порядок, в котором удобно собирать проект с нуля.
Коммиты должны отражать реальные законченные этапы работы, а не искусственно
создавать видимость длительной разработки.

## Рекомендуемая последовательность

| № | Сообщение коммита | Что добавить или реализовать | Зачем этот этап нужен |
|---:|---|---|---|
| 1 | `chore: initialize Python project` | `pyproject.toml`, `requirements.txt`, `.gitignore`, `LICENSE` | Создать пакет, определить версию Python и зависимости. |
| 2 | `feat: add ICAP error types` | `sandbox_icap/errors.py` | Ввести отдельные исключения для ошибок протокола, неполного чтения, неверного ENC1 и слишком большого тела. |
| 3 | `feat: implement buffered TCP reader` | `sandbox_icap/stream.py` | Научиться читать из TCP-потока строку до разделителя и заданное число байтов. |
| 4 | `feat: parse encapsulated HTTP headers` | `sandbox_icap/http_message.py` | Проверять status line, заголовки и Content-Length, сохраняя исходные байты заголовков. |
| 5 | `feat: decrypt ENC1 payloads with AES-GCM` | `sandbox_icap/crypto.py`, `tests/test_crypto.py` | Добавить разбор контейнера ENC1, AES-256-GCM и тесты успешной расшифровки и ошибок аутентификации. |
| 6 | `feat: parse ICAP RESPMOD requests` | Начальная часть `sandbox_icap/icap_protocol.py` | Разобрать request line и заголовки ICAP, проверить Encapsulated и прочитать ICAP chunks. |
| 7 | `feat: serialize encapsulated ICAP responses` | Завершить `sandbox_icap/icap_protocol.py` | Сформировать ICAP 200 и ICAP 4xx, добавить ISTag и chunked-кодирование ответа. |
| 8 | `feat: add sequential TCP ICAP server` | `sandbox_icap/server.py` | Связать сетевой слой, парсинг HTTP/ICAP и расшифровку в один серверный сценарий. |
| 9 | `feat: add command-line configuration` | `sandbox_icap/__main__.py`, точка входа в `pyproject.toml` | Добавить параметры host, port, timeout, лимита body и уровня логирования. |
| 10 | `test: add TCP integration test helpers` | `tests/conftest.py`, `tests/helpers.py` | Автоматически запускать сервер на свободном порту и подготовить функции тестового клиента. |
| 11 | `test: cover ICAP server over TCP` | `tests/test_server_integration.py` | Проверить реальные TCP-соединения, chunk boundaries, бинарные данные, ошибки и восстановление сервера. |
| 12 | `build: add Docker image and project docs` | `Dockerfile`, `.dockerignore`, `README.md` | Обеспечить сборку контейнера и описать запуск, тесты и ограничения реализации. |
| 13 | `style: apply PEP 8 and configure Ruff` | Python-файлы, `pyproject.toml`, `requirements-dev.txt` | Привести форматирование к общему стилю, добавить линтер и перевести комментарии/docstrings на русский. |

## Как делать коммиты

1. Реализуй очередной этап и проверь его вручную или тестами.
2. Посмотри изменения командой `git diff`.
3. Убедись, что в коммит не попали временные файлы, виртуальное окружение,
   кэш pytest или секреты.
4. Добавь только файлы текущего этапа через `git add`.
5. Проверь staged diff командой `git diff --cached`.
6. Создай коммит с коротким сообщением, описывающим результат этапа.

Пример команд:

```bash
git status
git diff
git add sandbox_icap/errors.py
git diff --cached
git commit -m "feat: add ICAP error types"
```

Если один файл развивается в несколько этапов, как `icap_protocol.py`, можно
добавлять его изменения частями с помощью `git add -p`. Перед каждым коммитом
проверяй, что staged-версия не содержит незавершённый код.

## Проверки перед финальным коммитом

```bash
python -m compileall -q sandbox_icap tests
pytest -q
ruff check sandbox_icap tests
ruff format --check sandbox_icap tests
git diff --check
```

`ruff` устанавливается вместе с dev-зависимостями:

```bash
python -m pip install -r requirements-dev.txt
```

## Важное замечание об истории

Не создавай задним числом фиктивные даты, авторов или коммиты, если проект уже
написан целиком. Лучше действительно пройти этапы по порядку, понимая и проверяя
каждый слой. История должна показывать реальную последовательность решений и
изменений.

## Дополнение: поддержка ICAP Preview по обновлённому ТЗ

Эти изменения добавляются поверх исходной реализации отдельными коммитами:

| № | Сообщение коммита | Что добавить или реализовать | Зачем этот этап нужен |
|---:|---|---|---|
| 14 | `feat: support ICAP Preview continuation` | `sandbox_icap/icap_protocol.py`, `sandbox_icap/server.py` | Разобрать `Preview: N`, накопить preview chunks, отправить `100 Continue` до чтения остатка и дочитать body в том же TCP-соединении. |
| 15 | `test: cover ICAP Preview flow over TCP` | `tests/test_server_integration.py` | Проверить двухэтапный обмен на настоящем TCP-соединении, сохранение HTTP-заголовков, корректный Content-Length и Preview с `ieof`. |
| 16 | `docs: document ICAP Preview support` | `README.md`, `COMMIT_PLAN_RU.md` | Описать поддерживаемый Preview flow, `100 Continue`, `ieof` и оставшиеся ограничения реализации. |

Тест Preview должен отправлять только первую часть контейнера до получения `100 Continue`.
Остаток тела отправляется только после промежуточного ответа, иначе тест не проверяет
главное требование протокола — сервер не должен ждать остаток до отправки `100 Continue`.
