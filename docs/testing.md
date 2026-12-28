# Тестирование в Docker

Все тесты, измерение покрытия, lint, type-check и сборка выполняются в Docker. Backend использует отдельную PostgreSQL 16 из `compose.test.yml`: у неё нет опубликованных портов, данные хранятся в tmpfs. Рабочий стек и его volumes в проверках не участвуют.

## Полный прогон

Команды выполняются последовательно из корня репозитория. Не запускайте несколько backend-наборов одновременно против одной тестовой БД: fixtures очищают её состояние перед каждым интеграционным тестом.

```powershell
docker compose -p mpvm-ui-tests -f compose.test.yml up -d test-postgres
docker compose -p mpvm-ui-tests -f compose.test.yml run --rm --build tests python -m pytest -p no:cacheprovider --cov=app --cov-branch --cov-report=json:output/coverage-python.json
docker compose -p mpvm-ui-tests -f compose.test.yml run --rm --build --no-deps frontend-tests
docker compose -p mpvm-ui-tests -f compose.test.yml run --rm --build --no-deps e2e
```

`Dockerfile.test` устанавливает backend test-зависимости; текущие исходники монтируются только для чтения. `Dockerfile.frontend.test` устанавливает frontend-зависимости через `npm ci` по lockfile и включает текущие исходники при сборке. Поэтому для повторной проверки изменённого frontend используйте `--build`.

## Быстрый цикл (без PostgreSQL и без coverage)

Для локальной итерации достаточно unit-набора без интеграционных тестов (≈2 мин вместо ≈18):

```powershell
docker compose -p mpvm-ui-tests -f compose.test.yml run --rm tests python -m pytest -p no:cacheprovider --ignore=tests/integration
```

Для конкретного модуля — только его файл: `... tests/test_<module>.py`. Интеграционный набор и покрытие запускайте перед коммитом, как в «Полном прогоне».

Каждый тест ограничен 120 секундами (`pytest-timeout`, `addopts` в `pyproject.toml`): зависший тест падает за 2 минуты, а не останавливает весь прогон на неопределённое время. Не запускайте прогон, пока дерево исходников изменяется параллельно (stash/commit во время теста даёт ложные ошибки alembic и зависание).

`frontend-tests` проверяет границы импортов, запускает TypeScript, Vitest с покрытием, ESLint, Prettier и Vite build. Для сверки команд с OpenAPI выполните `docker compose -p mpvm-ui-tests -f compose.test.yml run --rm --build --no-deps tests python -m scripts.generate_client_types --check`. `e2e` использует системный Chromium внутри образа и запускает приложение в браузере через Playwright. В этих контейнерах внешняя сеть отключена; браузерные API-ответы подменены fixtures, реальные операции MP VM не запускаются.

Отчёты сохраняются в `output/coverage-python.json`, `output/coverage-js/coverage-summary.json`, `output/playwright/report/`; неудачные e2e оставляют traces и screenshots в `output/playwright/results/`. Сборка frontend остаётся внутри временного test-контейнера.

В `tests/test_architecture_contracts.py` сравниваются сигнатуры 211 исходных операций и 68 моделей. В отдельном интерпретаторе внутри Docker проверяется загрузка API, процессов исполнения и модулей интеграции без предварительных импортов. `tests/integration/test_progress_stream_db.py` запускает Uvicorn на loopback и проверяет получение события браузерной сессией через HTTP.

Сервис `demo-ui-smoke` сохраняет новые снимки в `output/playwright/demo-ui`. Отслеживаемые снимки из `output/demo-ui` остаются без изменений.

## Время обхода дерева карточки

Для сравнения используйте `stats.stage_duration_ms.tree` из `build.snapshot.completed`. Дерево и уязвимости собираются одновременно. Складывать их длительности нельзя. Оценить среднее число занятых обработчиков дерева можно по формуле `(request_duration_ms.tree_node + request_duration_ms.tree_collection + request_duration_ms.metadata) / stage_duration_ms.tree` внутри `stats`. Отсутствующие счётчики равны нулю. Время операции включает ожидание допуска к HTTP внутри клиента. Сравнивайте карточки с близкими `request_counts`, отдельно для одиночных и параллельных сборок. Проверяйте также `http.rate_limited`, `http.retries`, `warnings` и `complete`.

В Docker сравнили `traverse_tree` на коде `86bfcd2` и с пополнением очереди по одному завершившемуся запросу. Для синтетического дерева воспроизвели длительности HTTP из журнала одной сборки без пересечений с другими карточками. Внутри каждого типа запросов задержки назначались по времени старта. При 20 потоках один прогон занял 148,025 с до изменения и 85,212 с после. Оба варианта выполнили 39 899 запросов. Совпали контрольные суммы упорядоченных списков узлов (28 741), коллекций (11 156) и строк (241 084).

В парном прогоне две карточки по 5 000 узлов и 2 000 коллекций делили общий семафор и кеш метаданных. Длительности обоих обходов составили 36,107 и 40,415 с до изменения, 30,215 и 33,589 с после него. В обеих версиях общий пик составил 20 одновременных запросов, выполнено 14 002 запроса. Для каждой карточки совпали контрольные суммы всех трёх списков. Эти замеры изолируют очередь и обход дерева. Они не включают реальный MP VM, допуск через PostgreSQL, сбор уязвимостей и сохранение.

## Повторное сохранение карточки после миграции 0083

В отдельной тестовой PostgreSQL выполните полное сохранение одной и той же карточки не менее трёх раз через `upsert_asset_card`. Измеряйте время от входа до возврата функции, включая фиксацию транзакции. Первое сохранение формирует версии разделов. Для повторных вызовов проверьте историю, `last_seen`, `stats.save_stages_ms`, число событий `AssetInventoryUpdated` и режим `risk_projection.refresh`. Затем измените один раздел. Сравните результаты с полной записью на тех же входных данных. При сравнении табличных строк учитывайте порядок, повторы и NULL.

В локальном замере PostgreSQL 16 с одной архивной карточкой (28 838 узлов, 11 347 коллекций, 260 377 строк таблиц) два повторных вызова на версии `3702988` заняли 42,965 и 25,772 с. После миграции первое сохранение существующей карточки заняло 36,441 с, повторные — 3,798 и 3,587 с. Количество строк и контрольные суммы содержимого совпали для узлов, коллекций, элементов, строк таблиц, полей поиска, каталога, программного инвентаря, групп и находок. Из сравнения исключены технические идентификаторы, ссылки на идентификаторы групп и время записи. В замер не входили сетевой сбор дерева и развёртывание всего архива. Результат зависит от данных и нагрузки стенда.

## Восстановление и нагрузка

В CI отдельное задание `recovery-and-load` использует временную PostgreSQL. Следующие команды из корня проекта повторяют проверку. Выберите свободное имя тестового проекта. После проверки его база в tmpfs исчезает.

```powershell
docker compose -p mpvm-runtime-ci -f compose.test.yml build tests
docker compose -p mpvm-runtime-ci -f compose.test.yml run --rm -T tests python scripts/seed_demo.py
docker compose -p mpvm-runtime-ci -f compose.test.yml --profile recovery run --rm -T restore-check
docker compose -p mpvm-runtime-ci -f compose.test.yml run --rm -T -e MPVM_ENFORCE_PERFORMANCE=1 tests python -m pytest -p no:cacheprovider -q -s tests/integration/test_runtime_load_db.py tests/integration/test_risk_projection_cost_db.py
docker compose -p mpvm-runtime-ci -f compose.test.yml run --rm -T tests python -m pytest -p no:cacheprovider -q tests/integration/test_executor_resilience_db.py tests/integration/test_runtime_telemetry_db.py tests/integration/test_consistency_db.py
docker compose -p mpvm-runtime-ci -f compose.test.yml --profile recovery down
```

`restore-check` получает дамп исключительно с `test-postgres`. На время проверки на источнике не должно быть других писателей. Скрипт разворачивает свежий кластер в отдельном контейнере с локальным Unix-сокетом, сравнивает счётчики и контрольные суммы записей 17 таблиц, проверяет индексы и ссылки событий и выполняет пробную запись Outbox с откатом. Дамп и восстановленная база находятся во временной файловой системе. Доступный объём tmpfs должен вмещать оба объекта.

Для самостоятельной проверки доверенной резервной копии в формате `pg_dump -Fc` можно запустить тот же скрипт без сети. Пример для PowerShell и архива PostgreSQL 16, подготовленного после применения `0082`. Подставьте путь к файлу. Отдельная проверка не сравнивает содержимое с источником.

```powershell
$archive = (Resolve-Path -LiteralPath 'D:\backup\archive.dump').Path
docker run --rm --network none --read-only --user postgres --tmpfs /tmp:mode=1777 --tmpfs /var/lib/postgresql/data:mode=1777 -v "${archive}:/backup/archive.dump:ro" -v "${PWD}/scripts:/checks:ro" postgres:16-alpine sh /checks/verify_restore.sh /backup/archive.dump
```

Старый дамп может не проходить создание вычисляемых полей паспорта при пустом `search_path`. Миграция `0082` исправляет определения функций для новых дампов. Существующий архив остаётся без изменений. Проверка не восстанавливает ключи сессий, внешние файлы и настройки MP VM.

### Что измеряет нагрузочный прогон

- `test_runtime_load_db.py` публикует 1 200 изменений для 600 операций, проверяет отсутствие дубликатов, затем запускает четыре обработчика и четыре читателя. Проверяется 80 пар запросов списка и сводки. Тестовые обработчики не обращаются к MP VM.
- `test_risk_projection_cost_db.py` сравнивает результаты и медианы запроса по исходным данным и по проекции на 40 000 синтетических кейсов. Дополнительно замеряет полную сборку и пересчёт одного ключа.
- При `MPVM_ENFORCE_PERFORMANCE=1` сборка 1 200 событий ограничена 15 секундами, p95 пары чтений должен быть ниже 750 мс, пропускная способность очереди — не менее 20 заданий в секунду. Медиана чтения сводки должна быть ниже 70% медианы прямого расчёта. Частичный пересчёт должен быть быстрее полного или занимать менее 50 мс. Это пороги CI на синтетических данных. Для рабочей системы нужны замеры на её объёмах.
- Тесты отказоустойчивости останавливают только собственные процессы, проверяют переход роли к резерву, отмену до коммита, потерю аренды, потерю сигнала, несовместимую версию команды и сохранение W3C-контекста. Два мигратора параллельно обновляют отдельную тестовую базу с `0079`, затем проверяют откат и повторное обновление.

## Python quality gate и пороги покрытия

После получения обоих отчётов:

```powershell
docker compose -p mpvm-ui-tests -f compose.test.yml run --rm --no-deps tests sh -c 'ruff check app/core app/api app/automations app/domain app/mpvm app/modules app/repositories app/services app/factory.py app/bootstrap.py app/execution_worker.py app/contracts.py app/http_compat.py app/telemetry.py app/tracing.py app/execution_fence.py app/persistence/connection.py app/background.py app/wiring.py app/mpvm_client.py mcp_server tests/test_architecture.py tests/test_module_isolation.py tests/test_card_assembly.py tests/integration/test_executor_resilience_db.py tests/integration/test_runtime_telemetry_db.py tests/integration/test_consistency_db.py tests/integration/test_runtime_load_db.py tests/architecture_rules.py tests/test_architecture_contracts.py tests/test_automations.py tests/mcp_server && mypy app/core app/api app/automations app/domain app/mpvm app/modules app/repositories app/services app/factory.py app/bootstrap.py app/execution_worker.py app/contracts.py app/http_compat.py app/telemetry.py app/tracing.py app/execution_fence.py app/persistence/connection.py app/background.py app/wiring.py app/mpvm_client.py mcp_server && python scripts/check_coverage_thresholds.py --report output/coverage-python.json && python scripts/check_coverage_ratchet.py --python output/coverage-python.json --frontend output/coverage-js/coverage-summary.json'
```

`.coverage-ratchet.json` защищает общее покрытие строк отдельно для Python и frontend. `.coverage-thresholds.json` задаёт пороги ветвей для критической и остальных групп backend, а `module_floors` — отдельные требования строк/ветвей для выбранных модулей. Отсутствующий в отчёте модуль тоже приводит к отказу gate.

Vitest учитывает все `src/**/*.js`, `src/**/*.jsx`, `src/**/*.ts` и `src/**/*.tsx`, включая не импортированные тестами исходники; исключены только сами `src/test/`. Для Python измеряются строки и ветви всего `app`. Проценты строк и ветвей считаются отдельно: объединённый `percent_covered` в pytest-cov JSON не является процентом строк.

## Что проверяют расширенные наборы

- Диагностика: архивы, фильтрация по операции/trace/job, повреждённые файлы, redaction, HTTP/SQL telemetry, CLI, commit/rollback PostgreSQL.
- MP VM: HTTP-конверты, пагинация, пустые коллекции, CSV/PDQL, сканеры, динамические группы, завершение/таймаут/остановка, сохранение успешных precheck-целей.
- HTTP-сервисы: фильтры, ограничения доступа, ошибки, expected_version, идемпотентность, cancel/retry.
- Автоматизации: валидация определений, условия и сохранённые результаты шагов, восстановление, отмена, ограничения повторов, ошибки scheduler/webhook. Повторный запуск с тем же ключом возвращает исходный run даже после публикации новой версии; изменение параметров запроса с тем же ключом даёт HTTP 409 без создания второго run. Если run удалён между загрузкой определения и началом шага, обработчик шага не вызывается, а связанная операция завершается как `cancelled` с `finished_at` и прогрессом 100%.
- VM workflow: дедупликация workers, восстановление child-операций, частичный прогресс, временно отсутствующие операции, ошибки запуска, отмена и сохранение конечного статуса при запоздалой ошибке.
- PostgreSQL: группы активов, контекст и приоритет риска, кампании, атомарность, версии и аудит. Remediation проверяет согласованное применение фильтров, общий счётчик на пустой странице, ручные сроки SLA, конфликт версий, комментарии, явное подтверждение возобновления исключений и повторное открытие устранённой уязвимости.
- Безопасность: LDAP-фильтры/OU/группы, сетевые отказы, пароли, лимит входа, пользователи и роли, последний администратор, отзыв сессий, настоящее HTTP/RBAC взаимодействие.
- Каталог паспортов: прогресс, результаты и аргументы фоновых detail-задач, ошибки загрузки/постановки в очередь, ограничение длины сообщений, отмена до запроса и перед отправкой detail-задач. PostgreSQL проверяет единственное активное обновление, его приоритет над более новой завершённой операцией, восстановление после перезапуска и сохранение конечного статуса при запоздалом прогрессе или отмене.
- Пассивная синхронизация паспортов: `tests/test_passport_scheduler.py`, `tests/test_passport_lifecycle_boundaries.py`, `tests/test_periodic_passport_worker.py` и `tests/test_passport_snapshot_validation.py` проверяют интервал/отмену/ошибки loop, обход TTL только в periodic режиме, завершение parent после child и полноту каталога до записи. `tests/integration/test_passport_periodic_reservation_db.py`, `tests/integration/test_passport_content_db.py` и `tests/integration/test_periodic_passport_sync_db.py` проверяют реальные PostgreSQL-транзакции, конкурентное резервирование, unchanged JSON без content UPDATE, изменения только деталей, перевыпуск без CVE с сохранением findings/remediation, interruption/retry. MP VM заменён fake transport; реальные удалённые операции не выполняются.
- Compliance и attention/search: реальные SQL-запросы, приоритет даты завершённого сканирования над датой карточки, свежесть на границе 30 дней, выборка активов и scope, дедупликация по источнику, сортировка и общий счётчик на пустой странице. Проверяются права каждой категории поиска/attention, просроченные SLA, retry-действия, причины неполного покрытия, курсоры, исключение удалённых задач и resolved-кейсов, буквальный поиск `%`, `_`, обратной косой черты и SQL-спецсимволов.
- Пресеты ПО: поиск по любой части названия без учёта регистра во всех шести пресетах, включая `git` → `GitLab CE`; фильтры версии и Windows сохраняются. 16 PostgreSQL-тестов проверяют реальные запросы, группировку установок, спецсимволы и точный выбор продукта/версии для списка активов. UI-тест проверяет передачу частичного запроса и полного названия найденного продукта при открытии активов.
- Frontend: маршруты и доступ, загрузка/ошибки/повтор, React Query и polling, черновики задач, уведомления, compliance-отчёты, автоматизации, устранение, SLA, кампании и импорт CSV.
- E2E: desktop/tablet/mobile, операции и диагностика, отдельные действия выбора задачи/результатов/создания, применение выборки уязвимостей, workflow и scan-confirmed устранение.

100% строк и ветвей закреплены порогами для 24 backend-модулей: диагностика, config, OAuth, LDAP, сервисы/репозитории риска и групп активов, сервис диагностики операций, выделенные API-роутеры, репозиторий автоматизаций и VM-workflow, domain/repository/service compliance, репозиторий attention/search, репозиторий и сервис обновления каталога паспортов. У модулей без ветвей gate считает покрытие ветвей равным 100%. Ещё для сервиса автоматизаций и репозитория remediation установлены повышенные минимальные пороги строк и ветвей. UsersPage и ComplianceDashboard также имеют 100% строк и ветвей; App, useAppData и RemediationPage покрыты на 100% строк.

Полный проект пока не имеет 100% покрытия. Основные оставшиеся пробелы — большие переходные фасады `app/main.py`, `app/db.py`, `src/panels.jsx` и отдельные workflow/UI ветви. Интеграционные тесты PostgreSQL проверяют версии runbook, восстановление и отмену запусков, повторы webhook, SLA, истечение исключений, сверку уязвимостей, freshness/truncation и классификацию инвентаря; они также закрепляют найденное сохранение общего числа при пустой странице пагинации.

## Контрольный прогон 24 декабря 2026 года

На синтетических данных в Docker прошли 2 307 backend-тестов и 26 подтестов с PostgreSQL 16, 407 тестов frontend и 44 сценария Chromium. Расширенный набор для PostgreSQL 18 включал 291 тест. Покрытие строк Python составило 92,47%, frontend — 77,24%. Покрытие ветвей критической группы составило 92,2%, остальных модулей — 76,3%. Отдельные пороги выполнены. Два предупреждения backend связаны с устаревшими именами в ldap3 и pyasn1.

В локальном нагрузочном прогоне на PostgreSQL 18 публикация 1 200 изменений заняла 0,562 с. Четыре исполнителя завершили 600 синтетических заданий со скоростью 208,5 задания в секунду. При четырёх читателях медиана пары «список и сводка» составила 29,08 мс, p95 — 36,90 мс. По 40 000 кейсов медианы прямого расчёта и чтения проекции составили 71,66 и 1,83 мс. Полная сборка заняла 91,05 мс, частичная — 9,79 мс.

На отдельном демостеке с двумя планировщиками и двумя локальными обработчиками проверены показ новой операции в открытой вкладке, приём диагностики, связь HTTP-запроса и задания в Tempo, данные 16 панелей Grafana и восстановление из дампа. Во время браузерных тестов с подменённым API прокси Vite сообщал об отсутствии сервера диагностики. В проверке с FastAPI тот же адрес вернул HTTP 202. Рабочий архив и реальный MP VM в измерениях не участвовали.
