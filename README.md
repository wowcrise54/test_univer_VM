# MP VM REST API Client

## Обзор (единый VM-контур)

Страница «Обзор» (`/vm`) объединяет запуск сканирования, постобработку, пересчёт риска, устранение и проверочное сканирование. Каждый запуск сохраняется в `vm_workflow_runs`, а его этапы — в `vm_workflow_steps`; состояние восстанавливается после перезапуска приложения. Старые страницы и API остаются доступными.

- `GET /api/vm/overview` — операционная сводка, покрытие, риск и очередь внимания;
- `GET /api/vm/workflows`, `GET /api/vm/workflows/{id}` — история и этапы выполнения;
- `POST /api/vm/workflows/scan` — управляемый scan-конвейер;
- `POST /api/vm/workflows/{id}/cancel`, `POST /api/vm/workflows/{id}/retry` — отмена и безопасный повтор;
- `POST /api/remediation/campaigns/{id}/verify` — refresh-сканирование уникальных активов кампании и автоматическая сверка кейсов.

Принятие риска и ложное срабатывание являются срочными исключениями: для них обязательны обоснование и будущий срок окончания. После истечения исключение автоматически возвращается в открытую очередь и фиксируется в аудите.

## Дашборд уязвимостей

Страница `/vulnerabilities` показывает текущий срез уязвимостей из сохранённых в PostgreSQL карточек `asset_cards`.

- `GET /api/vulnerabilities/summary` — общие показатели и распределения;
- `GET /api/vulnerabilities` — агрегированный список уязвимостей с пагинацией;
- `GET /api/vulnerabilities/hosts` — список затронутых хостов для выбранной уязвимости и drill-down до найденных компонентов;
- `GET /api/vulnerabilities/trends` — агрегированная история totals, coverage и severity с дневными или недельными интервалами.

В показателях `findings` означает число нормализованных вхождений уязвимостей после применения фильтров, `affected_hosts` — число уникальных хостов хотя бы с одним таким вхождением, а `unique_vulnerabilities` — число уникальных ключей уязвимости. Доступны фильтры по критичности, источнику (ОС или ПО), CVE или названию уязвимости, а также по имени, IP или FQDN хоста. Выбор уязвимости открывает связанные хосты; из строки хоста можно открыть конкретную находку, взять её в устранение и перейти в рабочий кейс.

Миграции `0056`–`0060` готовят сводку и страницы уязвимостей MP VM, Wazuh и CIRCL. При установке PostgreSQL группирует совпадения по пакетам и сохраняет сводку в `vulnerability_dashboard_primary`. На большой базе эта однократная операция требует дополнительного времени и места.

При прямом переходе на `/dashboards` браузер проверяет сессию параллельно с загрузкой интерфейса. При наличии права `assets.read` он запрашивает `GET /api/vulnerabilities/summary?initial=true`. Пока сводка обновляется, сервер может вернуть предыдущие ненулевые показатели с `details_pending=true` и `snapshot.stale=true`. Страница показывает время снимка и запрашивает полную сводку. Для запросов с фильтрами этот режим не применяется.

Изменения записываются в очередь в той же транзакции, что и исходные данные. Обработчик сводки проверяет очередь через 200 мс после каждого прохода и пересчитывает вклад затронутых хостов и паспортов. Публикация сводки сразу будит обработчик фильтров. Он также проверяет изменения при запуске и через 10 с после каждого прохода. Каждый обработчик использует свою блокировку PostgreSQL и публикует результат атомарно. При точечной смене критичности пересчитываются затронутые ключи уязвимостей и хосты. Массовые изменения, смена CVE и изменение состава источников могут потребовать полной сборки фильтров. Пока она идёт, обычные запросы с фильтрами могут выполняться медленнее.

Таблицы `vulnerability_dashboard_rows` и `vulnerability_dashboard_summary` содержат агрегаты по источнику и критичности, а также по наличию исправления и критичности. Для сочетания источника с наличием исправления и для поиска по тексту исправления используются исходные находки. Поиск и детализация используют `vulnerability_dashboard_cti`. Тексты исправлений и подробности паспортов читаются при запросе страницы.

Готовность сводки, списка и фильтров по исправлениям можно проверить в локальной PostgreSQL.

```sql
SELECT p.built_at AS primary_at, s.built_at AS filters_at,
       NOT EXISTS (SELECT FROM vulnerability_dashboard_changes) AS primary_ready,
       s.built_at IS NOT NULL AND NOT EXISTS (SELECT FROM vulnerability_dashboard_edits)
          AND NOT EXISTS (SELECT FROM vulnerability_dashboard_dirty WHERE NOT fixes_only) AS ready,
       s.built_at IS NOT NULL AND NOT EXISTS (SELECT FROM vulnerability_dashboard_edits)
          AND NOT EXISTS (SELECT FROM vulnerability_dashboard_dirty) AS fixes_ready
FROM vulnerability_dashboard_primary p
LEFT JOIN vulnerability_dashboard_summary s ON s.origin = '' AND s.scope = '';
```

`MPVM_VULNERABILITY_ROLLUP_ENABLED=false` отключает фоновый обработчик и чтение агрегатов. При повторном включении обработчик проверяет накопленные изменения.

Основные таблицы дашборда отражают последнее сохранённое состояние карточек. Блок «Динамика риска» хранит отдельные агрегированные снимки за последние 90 дней; история начинается с миграции и не содержит drill-down до прошлых findings или хостов. Исторический scope всегда охватывает все локальные карточки и не зависит от фильтров текущего среза. Если исходная группа была усечена, точка получает `coverage.complete=false` и считается нижней оценкой фактического количества.

## Устранение

Страница `/remediation` ведёт рабочие кейсы для каждой пары «актив + нормализованная уязвимость». Кейсу можно назначить ответственного, рабочий статус, срок, комментарий или ограниченное по времени принятие риска. Статус `resolved` устанавливается только после полного и свежего обновления карточки, в котором finding больше не присутствует; повторное обнаружение переоткрывает кейс. Все изменения сохраняются в журнале, а `expected_version` защищает от одновременной перезаписи.

SLA по умолчанию: Critical — 7, High — 30, Medium — 90, Low — 180 дней. Матрица редактируется в интерфейсе; ручной срок не пересчитывается политикой. Ежедневный дайджест просроченных и приближающихся сроков создаётся во встроенных уведомлениях и передаётся в настроенный webhook.

- `GET /api/remediation/cases`, `GET /api/remediation/cases/{id}` — очередь и карточка кейса;
- `POST /api/remediation/cases/start` — идемпотентно взять находку на выбранном хосте в устранение;
- `PATCH /api/remediation/cases/{id}`, `POST /api/remediation/cases/bulk-update` — единичные и массовые изменения;
- `GET /api/remediation/summary`, `GET|PUT /api/remediation/policy` — KPI и SLA;
- `GET /api/remediation/resolution-stats` — подтверждённые сканированием устранения, динамика и последние события за 7/30/90 дней.

Статистика устранений доступна отдельным разделом на странице `/vulnerabilities`. Она строится по событиям `finding_absent`, поэтому подтверждённое устранение остаётся в истории, даже если более позднее сканирование снова обнаружило уязвимость.

## Архитектура и проверки качества

Проект использует application factory, FastAPI lifespan, доменные `APIRouter`, контейнер процессных ресурсов, сервисный и репозиторный слои, Alembic и TanStack Query. Текущие публичные API и маршруты UI сохранены. Подробная карта модулей и правила расширения находятся в [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

Локальные проверки выполняются только в Docker против отдельной тестовой PostgreSQL. Полный набор команд и правила покрытия находятся в [`docs/testing.md`](docs/testing.md).

```powershell
docker compose -p mpvm-ui-tests -f compose.test.yml up -d test-postgres
docker compose -p mpvm-ui-tests -f compose.test.yml run --rm --build tests
docker compose -p mpvm-ui-tests -f compose.test.yml run --rm --build --no-deps frontend-tests
docker compose -p mpvm-ui-tests -f compose.test.yml run --rm --build --no-deps e2e
```

React/Vite web UI и FastAPI backend-клиент для MP VM / MP10.

Что умеет приложение:

- подключаться к MP VM через OAuth password grant или готовый Bearer token;
- защищать само приложение локальными учётными записями и ролями `admin`, `operator`, `viewer`;
- загружать справочники `credentials`, `scopes`, `scanner_profiles`;
- создавать, изменять, валидировать, запускать, останавливать и удалять задачи сканирования;
- запускать precheck перед основной задачей и останавливать долгие задачи по таймеру;
- выполнять PDQL, выгружать CSV, импортировать результат в локальную PostgreSQL;
- удалять активы из MP VM после успешного сохранения результата в локальную БД;
- показывать локальную таблицу сохранённых активов, ПО и уязвимостей;
- получать список паспортов уязвимостей через PDQL и открывать карточку паспорта по `internalId`.
- принудительно обновлять карточки активов и детали паспортов из MP VM, а также удалять их из локальной PostgreSQL.

Прямой функционал синхронизации внутренней PostgreSQL БД MP VM удалён. Приложение больше не использует отдельное подключение к source DB и старые endpoints синхронизации.

## Локальный запуск

Сначала поднимите PostgreSQL из compose или укажите свой DSN в `MPVM_DATABASE_URL`.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:MPVM_DATABASE_URL="postgresql://mpvm:mpvm@localhost:55432/mpvm"
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Откройте `http://127.0.0.1:8000`.

## React-разработка

Требуется Node.js 26 (версия закреплена в `.nvmrc`). Для воспроизводимой установки используйте lock-файл:

```powershell
npm ci
npm run dev
```

Vite dev server откроется на `http://127.0.0.1:5173` и будет проксировать `/api` на FastAPI `http://127.0.0.1:8000`.

Production-сборка кладётся в `app/static`:

```powershell
npm run build
```

## Docker

```powershell
docker compose -f docker-compose.corpnet.example.yml up --build
```

Dockerfile собирает React через Vite и копирует готовую статику в Python-образ. Данные PostgreSQL сохраняются в volume `mpvm_postgres`, CSV-экспорты - в `mpvm_exports`.

## Автоматизация

API автоматизации позволяет создавать последовательные runbook-сценарии, публиковать неизменяемые версии, запускать dry-run и рабочее выполнение, а также задавать cron-расписания с IANA timezone. Встроенный шаблон «Обновление устаревших карточек» ставит на обновление карточки старше `MPVM_COVERAGE_STALE_DAYS` (по умолчанию 14 дней) ограниченными параллельными пачками до 10 карточек; после клонирования и публикации ему можно назначить ежедневное cron-расписание. Для обновления используется одна выбранная существующая задача MP VM: её scope, scanner profile, коллекторы и учётные данные сохраняются, а targets заменяются на IP текущей карточки. Если задача ещё не зарегистрирована локально, backend импортирует её конфигурацию из списка задач MP VM до запуска пачки. Планировщик не запускает один runbook параллельно и не догоняет пропущенные окна. В интерфейсе `/automations` доступны расписания запуска задач MP VM (повтор и время либо свой cron), история запусков и уведомления; конструктора сценариев в интерфейсе нет.

Поддерживаемые шаги: запуск задачи сканирования с ожиданием постобработки, PDQL-экспорт, синхронизация паспортов, построение карточки актива, локальная выборка и уведомление. Для PDQL с удалением активов публикация требует точного подтверждения имени runbook; допуск связан с hash опубликованной версии.

Встроенные уведомления доступны через `/api/notifications`. Для внешней доставки укажите `MPVM_AUTOMATION_WEBHOOK_URL` и `MPVM_AUTOMATION_WEBHOOK_SECRET`; webhook подписывается HMAC-SHA256 в заголовке `X-MPVM-Signature` и повторяется через 1, 5 и 30 минут.

Плановые запуски требуют server-side учётных данных `MPVM_*`. Сессия, созданная только через браузер, не считается service account и после перезапуска не используется планировщиком.

## Надёжность и центр операций

Страница `/operations` объединяет сборку карточек активов, загрузку деталей паспортов, постобработку сканирования, PDQL-импорты и удаление активов. Активные операции опрашиваются раз в 2 секунды, история — раз в 15 секунд. Состояние и хронология сохраняются в PostgreSQL и не зависят от открытой вкладки браузера.

- `GET /api/system/status` — состояние приложения, PostgreSQL, сессии MP VM и фоновых исполнителей;
- `GET /api/operations` и `GET /api/operations/{id}` — список и детальная хронология;
- `GET /api/operations/summary` — глобальные счётчики активных и требующих внимания операций;
- `POST /api/operations/{id}/cancel` — идемпотентная остановка поддерживаемой операции;
- `POST /api/operations/{id}/retry` — безопасный повтор с новой операцией и ссылкой `retry_of`;
- `GET /api/operations/{id}/diagnostics` — очищенный ZIP-архив по `trace_id` или `job_id`;
- `GET|POST|DELETE /api/saved-views` — общие сохранённые фильтры терминала.

Запуски задачи и сборки карточки принимают `X-Idempotency-Key`. Повтор запроса с тем же ключом возвращает ранее созданную операцию и не запускает удалённое действие второй раз.

После перезапуска незавершённые сборки карточек и загрузки паспортов получают статус `interrupted` и могут быть повторены из центра операций. Постобработка сканирования использует существующий механизм lease/recovery и продолжает только безопасно возобновляемые этапы.

Ошибки API возвращаются в едином формате:

```json
{
  "detail": {
    "code": "DATABASE_UNAVAILABLE",
    "message": "Database is unavailable.",
    "operator_message": "Локальная база данных недоступна. Проверьте PostgreSQL и повторите действие.",
    "component": "database",
    "retryable": true,
    "trace_id": "...",
    "request_id": "...",
    "context": {}
  }
}
```

## Диагностическое логирование

Backend, сборка карточек, MP VM HTTP, PostgreSQL и frontend пишут связанные JSONL-события в `MPVM_LOG_DIR` (по умолчанию `output/logs`). Каждый API-ответ содержит `X-Trace-ID`, `X-Request-ID` и `Server-Timing`; trace ID также показывается в задании сборки карточки и добавляется к frontend-ошибкам.

Полная карточка актива загружается параллельным конвейером с сохранением всех коллекций (`full=true`, лимиты и глубина не уменьшаются). Одновременно выполняется до `MPVM_ASSET_CARD_REQUEST_WORKERS=20` запросов, ограниченных общим потолком `MPVM_BACKGROUND_REQUEST_LIMIT=20`. Массовое обновление запускает до `MPVM_ASSET_CARD_REFRESH_WORKERS=10` независимых повторных сканирований, а `MPVM_SCAN_POSTPROCESS_WORKERS=10` позволяет одновременно отслеживать и обрабатывать их результаты. API и интерфейс могут уменьшить параллелизм отдельного запуска, но не превысить серверный лимит. Итоговая статистика карточки содержит длительности дерева, уязвимостей и сохранения, пиковый параллелизм и время ожидания очереди.

Уязвимости Docker-контейнеров собираются отдельным grouped PDQL по цепочке `Host.Softs<DockerEngine>.Containers` с join на `ImageSet.Images.Packages.@Vulners`. Нужный хост передаётся в `additionalFilterParameters.assetIds`: сам запрос не модифицируется. После получения `pdqlToken` backend читает заголовки контейнерных групп через `/api/assets_temporal_readmodel/v1/assets_grid/data`, а детальные строки пакетов и уязвимостей — через `/api/assets_temporal_readmodel/v1/assets_grid/group/data?limit=1001&pdqlToken=<token>`. Группы сохраняются по устойчивому `ContainerId`; `ImageId`, Docker Engine, пакет, `Q.VulnerStatus` и `Q.HowToFix` остаются в JSON находки. Значение `Q.Vulner.internalId` используется для связи с локальным паспортом уязвимости.

Для каждого запуска scanner task backend создаёт одну уникальную динамическую группу с predicate `(ImageSet)` после validation/precheck, дожидается её готовности и только затем запускает удалённое сканирование. Эта run-scoped группа остаётся доступной во время всего сканирования, повторных Docker PDQL-запросов и сборки карточек всех найденных активов. Каждый Docker PDQL-запрос содержит `${ASSET_SELECTOR}`, который перед отправкой заменяется на `Host.@Id = <UUID>` обрабатываемого хоста, поэтому контейнеры и уязвимости не смешиваются между активами. После terminal-состояния MP VM ей назначается сохраняемый deadline; по умолчанию группа удаляется не раньше чем через 600 секунд, а исчезновение подтверждается через `/api/assets_temporal_readmodel/v2/groups/hierarchy`. Незавершённая очистка восстанавливается после перезапуска приложения и повторяется при временной ошибке MP VM. Количество PDQL-попыток, задержка между ними, таймаут создания/удаления, период опроса и срок удержания задаются через `MPVM_DOCKER_DYNAMIC_GROUP_ITERATIONS`, `MPVM_DOCKER_DYNAMIC_GROUP_SETTLE_SECONDS`, `MPVM_DOCKER_DYNAMIC_GROUP_TIMEOUT_SECONDS`, `MPVM_DOCKER_DYNAMIC_GROUP_POLL_SECONDS` и `MPVM_DOCKER_DYNAMIC_GROUP_RETENTION_SECONDS`. Значение итераций `0` полностью отключает run-scoped группу и подготовительные Docker-запросы.

Файлы журналов: `app.jsonl`, `asset-card-build.jsonl`, `mpvm-http.jsonl`, `database.jsonl`, `frontend.jsonl`, `errors.jsonl`. Ротация задаётся через `MPVM_LOG_MAX_BYTES` и `MPVM_LOG_BACKUP_COUNT`, срок хранения — через `MPVM_LOG_RETENTION_DAYS`.

`MPVM_DEBUG_PAYLOADS=true` включает отдельный `debug-payloads.jsonl` с телами запросов и ответов MP VM. Тела ограничиваются `MPVM_DEBUG_PAYLOAD_MAX_BYTES` и очищаются от token/password/secret/cookie/Authorization/api-key и реквизитов строки подключения. Этот режим предназначен только для кратковременной диагностики.

### Режим debug (`MPVM_DEBUG_MODE`)

`MPVM_DEBUG_MODE=true` в `.env` включает полный режим отладки (нужен перезапуск приложения; при старте пишется предупреждение `diagnostics.debug_mode.enabled`). Режим принудительно ставит уровень `DEBUG`, включает `MPVM_DEBUG_PAYLOADS` и дополнительно записывает:

* в `debug-payloads.jsonl` — каждый **входящий** запрос и ответ API (`http.inbound.request` / `http.inbound.response`: метод, путь, query, заголовки, тело, статус, длительность, размер) и каждый **исходящий** обмен с MP VM (`payload.captured`: заголовки, параметры, тело, статус, попытки, длительность);
* в `database.jsonl` — текст SQL-запросов и параметры (`db.query.started`: `statement`, `parameters`).

Все записи связаны `trace_id`/`request_id`. Защита данных: значения по ключам token/password/secret/cookie/authorization/api-key заменяются на `[REDACTED]` в заголовках, JSON, form-urlencoded и query; параметры SQL скрываются целиком, если запрос затрагивает такие поля; multipart-загрузки (CSV и т. п.), HTML/JS и потоковые ответы не записываются; тела обрезаются до `MPVM_DEBUG_PAYLOAD_MAX_BYTES`. Файлы `debug-*.jsonl*` удаляются через `MPVM_DEBUG_PAYLOAD_RETENTION_HOURS` (24 ч по умолчанию). Тела всё равно содержат рабочие данные, поэтому включайте режим только на время диагностики и затем возвращайте `MPVM_DEBUG_MODE=false`. Накладные расходы проверяются тем же `scripts/benchmark_logging_sla.py`.

Сбор логов с Linux-хоста (включая debug-файлы): `scripts/collect-container-logs.sh`, см. [docs/operator-guide.md](docs/operator-guide.md).

Диагностический архив по заданию или трассе:

```powershell
python -m app.diagnostics bundle --job-id <job-id>
python -m app.diagnostics bundle --trace-id <trace-id> --output output/diagnostics/trace.zip
```

Архив содержит очищенные события, сводку типов событий и безопасную конфигурацию логирования.

Для проверки накладных расходов выполните одинаковые 20 запросов после запуска приложения с `MPVM_LOG_LEVEL=INFO`, затем с `DEBUG`, и сравните p95:

```powershell
python scripts/benchmark_logging_sla.py run --url http://127.0.0.1:8000/api/asset-cards/<asset-id> --label INFO --output output/info.json
python scripts/benchmark_logging_sla.py run --url http://127.0.0.1:8000/api/asset-cards/<asset-id> --label DEBUG --output output/debug.json
python scripts/benchmark_logging_sla.py compare --info output/info.json --debug output/debug.json --max-overhead-percent 10
```

## Паспорта уязвимостей

Раздел `Паспорта` выполняет PDQL:

```pdql
select(@VulnerPassport, compact(VulnerPassport.CVEs),
VulnerPassport.SeverityRating, VulnerPassport.Score,
VulnerPassport.IssueTime, VulnerPassport.PackageId,
VulnerPassport.PackageVersion, VulnerPassport.Metrics)
| limit(0)
```

Backend сначала получает `pdqlToken`, затем забирает записи таблицы:

```http
GET /api/assets_temporal_readmodel/v1/assets_grid/data?limit=1001&pdqlToken=<token>
```

Из полученных `records` берётся `@VulnerPassport.internalId`. При открытии карточки выполняется запрос:

```http
GET /api/assets_temporal_readmodel/v1/vulnerabilities/{internalId}
```

В UI показывается сводка паспорта с названием, CVE, score, severity, описанием, исправлением, ссылками и идентификаторами. Отдельная вкладка с raw JSON не отображается.
Список паспортов можно фильтровать по CVE, названию, `internalId` и package. Поиск и пагинация по 50 строк выполняются на backend; тяжёлые `raw_record_json` и `raw_detail_json` не передаются в ответе списка. Полный JSON возвращается только при открытии конкретной карточки.
Список сохраняется в таблицу `vulnerability_passports` сразу после загрузки из `/assets_grid/data`, после чего HTTP-ответ возвращается пользователю. Детали догружаются фоновой задачей с прогрессом и отменой: одновременно выполняется до `MPVM_PASSPORT_DETAIL_WORKERS` запросов, записи сохраняются пачками по 100, а детали моложе `MPVM_PASSPORT_DETAIL_TTL_HOURS` часов повторно не запрашиваются.
Если MP VM перевыпустил паспорт под новым `internalId`, старая запись при обновлении заменяется новой: детали, привязки находок и ссылки remediation переносятся на новый паспорт, старая строка удаляется. При полном обновлении каталога (запрос по умолчанию, без лимита и фильтров) сопоставление идёт по `external_id` + пакет + версия, затем по `external_id` + пакет (новая версия пакета) и только при отсутствии данных о пакете — по `external_id`; неоднозначные случаи не склеиваются и возвращаются в `db.ambiguous`. Паспорта, которых нет в полном каталоге и для которых нет преемника, не удаляются, а считаются в `db.stale`. При частичном обновлении замена выполняется только по точному совпадению ключа.
Для больших выгрузок используйте поля `Сколько загрузить` и `Размер пачки`: пустой лимит загружает все доступные паспорта, а backend ходит в MP VM батчами до 10 000 записей через `offset + limit`.

При синхронизации паспортов отдельно выполняется короткий запрос текущих трендов:

```pdql
filter((VulnerPassport.IsTrend = true))
| select(@VulnerPassport, VulnerPassport.Score, VulnerPassport.Description,
VulnerPassport.IssueTime, VulnerPassport.IsTrendSince,
VulnerPassport.AffectedComponents.Vendor,
compact(VulnerPassport.AffectedComponents.Name))
| sort(VulnerPassport.IsTrendSince DESC)
```

Успешный ответ атомарно заменяет локальный снимок `vulnerability_passport_trends`; ошибка MP VM не удаляет предыдущий снимок. Дашборд читает его через `GET /api/vulnerabilities/trending` и считает заражённые хосты как `COUNT(DISTINCT asset_id)` по локальным findings, поэтому один хост с несколькими findings учитывается один раз. Принудительное обновление доступно через `POST /api/vulnerability-passports/trending/refresh`.

### ZIP-снимок Wazuh CTI на сервере

Для импорта положите один ZIP в `output/wazuh-snapshots/` рядом с `docker-compose.yml`. В контейнере эта папка доступна через существующее подключение `/app/output`. Дождитесь окончания копирования архива перед запуском обновления.

В разделе «Паспорта уязвимостей» нажмите «Обновить только Wazuh CTI». Имя ZIP может быть любым, например `cves.zip`. Номер снимка определяется по оригинальному имени JSON внутри, например `vd_1.0.0_vd_4.8.0_1990927_1748864308.json`. Приложение создаёт паспорта для CVE из MP VM и для новых CVE, чьи правила относятся к пакету и релизу Ubuntu или Debian из локальных карточек активов. Проверка актива сопоставляет правила с установленной версией пакета. При появлении новых пакетов или релизов обновление повторно проверит тот же ZIP.

Когда папка пуста, обновление скачивает снимок с Wazuh CTI. Архив на сервере сохраняется после обработки. Для перехода обратно на онлайн-обновление уберите его из папки. При ошибке чтения, устаревшем номере или нескольких ZIP причина появится в статусе операции.

### Пассивная синхронизация паспортов

Backend может самостоятельно обновлять каталог и детали паспортов без открытого браузера. Функция по умолчанию выключена. Для включения задайте в серверном окружении:

```dotenv
MPVM_PASSPORT_SYNC_ENABLED=true
MPVM_PASSPORT_SYNC_INTERVAL_SECONDS=3600
```

Интервал — целое число секунд не меньше 60, по умолчанию час после окончания предыдущей попытки. Первый проход запускается после готовности БД и подключения к MP VM; после простоя выполняется одна проверка, а не очередь пропущенных запусков. Без подключения проход пропускается без изменения локальных данных. Для работы после рестарта нужно серверное подключение MP VM: сессия, созданная только в браузере, не обеспечивает фоновый доступ.

Автоматический проход получает полный каталог и повторно проверяет все детали, обходя ручной `MPVM_PASSPORT_DETAIL_TTL_HOURS`. Это один detail GET на паспорт; интервал следует подбирать под размер каталога. Ручное обновление и runbook `passport_sync` сохраняют прежний TTL. Неполная выгрузка не считается доказательством удаления паспортов; неоднозначные замены не объединяются.

Прогресс и отмена доступны в `/operations` и существующих refresh/detail endpoints. Незавершённая операция после рестарта получает статус `interrupted`; её можно повторить. MVP рассчитан на один backend process.

## MCP-сервер для AI-клиентов

Модуль `mcp_server/` встроен в приложение и при `MPVM_MCP_ENABLED=true` отвечает на том же порту `8000` по пути `/mcp`: он отвечает на вопрос «на каких хостах есть уязвимость X» и показывает, описано ли исправление в паспорте MP VM. Он только читает данные через REST API приложения: каждый клиент подключается со своим персональным токеном, который выпускает администратор (области доступа, срок действия, отзыв, аудит), а права токена ограничены чтением. Подключается к любому клиенту с поддержкой MCP. Запуск, подключение и список инструментов — в [docs/mcp.md](docs/mcp.md).

## Основные endpoints приложения

- `POST /api/session/connect` - подключиться к MP VM.
- `GET /api/session` - текущее состояние подключения.
- `GET /api/mpvm/lookups` - получить credentials/scopes/profiles.
- `GET /api/mpvm/scanner-tasks/remote` - получить задачи из MP VM.
- `GET /api/scanner-tasks` - локально сохранённые задачи.
- `POST /api/scanner-tasks` - создать задачу через `POST /api/scanning/v4/scanner_tasks/create`.
- `PUT /api/scanner-tasks/{id}` - изменить задачу через `PUT /api/scanning/v4/scanner_tasks/{id}`.
- `POST /api/scanner-tasks/{id}/validate` - проверить задачу.
- `POST /api/scanner-tasks/{id}/start` - перед validation/precheck повторно отправить сохранённую в клиенте конфигурацию задачи через `PUT /api/scanning/v4/scanner_tasks/{id}`, затем запустить задачу и вернуть `202`; если локальная конфигурация отсутствует или PUT завершился ошибкой, удалённый старт не выполняется. Завершение сканирования, создание локальных карточек и удаление успешно просканированных активов в MP VM выполняются в фоне.
- `GET /api/scanner-tasks/{id}/postprocess-runs/latest` - получить прогресс фоновой обработки и статусы каждого target/asset.

После запуска основной задачи клиент опрашивает `/api/scanning/v2/runs/{runId}/jobs`. Каждый job с `runMode=default` обрабатывается отдельно сразу после перехода `errorStatus` в `success`; connection-check/precheck jobs исключаются. Для точного IP/FQDN успешного job asset разрешается без дополнительного фильтра по времени, после чего его локальная карточка пересобирается и перезаписывается.

Диагностические сообщения этой цепочки выводятся в стандартный лог приложения как JSON с префиксом `[scan-postprocess]`. В Docker их можно смотреть командой `docker compose logs -f mpvm-client` и фильтровать по `postprocess_run_id`, `task_id`, `job_id`, target или `asset_id`.
- `POST /api/scanner-tasks/{id}/stop` - остановить задачу.
- `POST /api/scanner-tasks/{id}/delete` - удалить задачу в MP VM и убрать локальную строку.
- `POST /api/exports/pdql` - выполнить PDQL, скачать CSV, импортировать в PostgreSQL и при необходимости удалить активы из MP VM.
- `POST /api/reports/vulnerabilities/{type}/csv` - скачать детальный CSV по локальным уязвимостям ОС (`os`), ПО (`software`) или Docker-контейнеров (`docker`); пустой `asset_ids` включает все сохранённые хосты.
- `POST /api/import/sample` - импортировать пример `host_software_vulnerabilities_10.104.103.0_24.csv`.
- `GET /api/assets` - таблица сохранённых строк уязвимостей.
- `GET /api/assets/summary` - сводка локальной БД.
- `POST /api/vulnerability-passports/query` - получить список паспортов уязвимостей по PDQL.
- `GET /api/vulnerability-passports/local` - получить компактную страницу сохранённых паспортов (`q`, `severity`, `pdql_token`, `limit`, `offset`).
- `GET /api/vulnerability-passports/detail-jobs/active` - получить активную фоновую загрузку деталей.
- `GET /api/vulnerability-passports/detail-jobs/{jobId}` - получить прогресс фоновой загрузки.
- `POST /api/vulnerability-passports/detail-jobs/{jobId}/cancel` - остановить фоновую загрузку.
- `GET /api/vulnerability-passports/{internalId}` - получить детальную карточку паспорта.
- `PUT /api/vulnerability-passports/{internalId}` - принудительно обновить основные поля и детали сохранённого паспорта из MP VM.
- `DELETE /api/vulnerability-passports/{internalId}` - удалить паспорт из локальной PostgreSQL.
- `GET /api/asset-cards/local` - получить сохранённые карточки активов.
- `GET /api/asset-cards/{assetId}` - получить сохранённую карточку актива.
- `PUT /api/asset-cards/{assetId}` - заново собрать и обновить сохранённую карточку из MP VM.
- `DELETE /api/asset-cards/{assetId}` - удалить карточку актива из локальной PostgreSQL.
- `POST /api/asset-cards/build-jobs` - запустить фоновую сборку полной карточки актива.
- `GET /api/asset-cards/build-jobs/active` - получить активную сборку карточки.
- `GET /api/asset-cards/build-jobs/{jobId}` - получить этап, монотонный `progress_percent` и счётчики сборки.
- `POST /api/asset-cards/build-jobs/{jobId}/cancel` - остановить сборку без сохранения частичного результата.
- `POST /api/asset-cards/refresh-scan/bulk` - поставить все сохранённые или только устаревшие карточки на ограниченное параллельное обновление через повторное сканирование; параметр `parallelism` задаёт число одновременных обновлений, прогресс публикуется в `/api/operations`.
- `GET /api/asset-cards/refresh-scan/templates` - получить пригодные локальные и удалённые задачи MP VM для выбора шаблона массового обновления.
- `GET /api/asset-card-query/fields` - каталог индексированных листовых полей карточек с типом, количеством хостов и примером.
- `POST /api/asset-card-query` - локальная выборка карточек по дереву правил AND/OR и областям `host`/`same_entity`.
- `POST /api/asset-card-query/export` - CSV всей выборки, независимо от текущей страницы UI.

Уязвимости в сохранённой карточке содержат `passport_ids` для совместимости и компактный массив `passports` для прямого открытия одного паспорта или выбора из нескольких.

## Сортировка и выборки по карточкам

Страница `/asset-query` работает только с локальными карточками PostgreSQL и не запускает обход MP VM. После обновления приложение в фоне индексирует старые карточки; покрытие видно над конструктором. Новые и обновлённые карточки переиндексируются в той же транзакции, что и основная запись.

`match_scope: "host"` связывает условия на уровне хоста. `match_scope: "same_entity"` требует одинаковый `entity_path`, поэтому, например, порт одного firewall-правила и действие другого не образуют ложного совпадения. Допускается до 20 правил и до трёх уровней групп.

Параметры `sort_by` и `sort_dir=asc|desc` поддерживаются в `/api/operations`, `/api/assets`, `/api/asset-cards/local` и `/api/vulnerability-passports/local`. Неизвестная колонка возвращает `422`; пустые значения располагаются после заполненных, а вторичный ключ обеспечивает стабильную пагинацию.

В таблицах карточки объекты и массивы не отображаются как сериализованный JSON: контейнер раскрывается в листовые строки, а технические `raw*`, `objectId` и `type` скрываются. Исходный диагностический снимок в PostgreSQL при этом не удаляется.

## Payload создания задачи

Backend строит payload по логике `mp10_export_VM_info.py`:

```json
{
  "name": "Windows audit 10.104.103.0/24",
  "description": "...",
  "scope": "<scope id>",
  "profile": "<scan profile id>",
  "agents": { "agentIds": ["<collector id>"] },
  "overrides": {
    "transports": {
      "windows": {
        "wmi_and_rpc_and_re": {
          "connection": {
            "auth": {
              "ref_value": "<credential id>",
              "ref_type": "credential"
            }
          }
        }
      }
    }
  },
  "include": { "assets": [], "targets": ["10.104.103.0/24"], "assetsGroups": [] },
  "exclude": { "assets": [], "targets": [], "assetsGroups": [] },
  "hostDiscovery": { "enabled": true, "profile": "<hostDiscovery profile id>" },
  "triggerParameters": { "isEnabled": false, "type": "Daily" },
  "deniedScanSettings": { "isEnabled": false, "periods": [] },
  "isFqdnPriority": true,
  "groups": []
}
```

## Авторизация в приложении

При первом запуске на пустой базе задайте `MPVM_BOOTSTRAP_ADMIN_PASSWORD` (не короче 12 символов). Имя первого администратора задаётся через `MPVM_BOOTSTRAP_ADMIN_USERNAME`, по умолчанию — `admin`. Учётная запись создаётся только при пустой таблице пользователей; последующее изменение переменных не сбрасывает пароль.

Роли:

- `admin` — все разрешения, включая пользователей, роли, диагностику и подключение MP VM;
- `operator` — чтение плюс управление задачами, операциями и карточками активов; автоматизации, SLA и безопасность исключены;
- `viewer` — чтение и формирование доступных отчётов;
- `engineer_windows`, `engineer_linux` — инженеры: раздел «Сканирование» (`/scans`), создание и запуск задач только по пресетам своей команды, без доступа к общему списку задач, учёткам и профилям. Пресеты настраивает администратор в разделе «Пресеты задач», подробности — в [docs/task-presets.md](docs/task-presets.md).

Системные роли неизменяемы. Администратор может клонировать их, собрать пользовательскую роль из каталога разрешений и назначить одному пользователю несколько ролей; эффективные права объединяются. Управление пользователями, ролями и глобальными настройками доступно сразу при наличии соответствующего разрешения. Решения доступа и критические изменения сохраняются в журнале аудита на 365 дней.

Сессии хранятся в PostgreSQL в виде SHA-256 отпечатков случайных токенов, передаются в `HttpOnly`/`SameSite=Strict` cookie и отзываются при выходе, блокировке пользователя или смене пароля. Для публикации через HTTPS установите `MPVM_AUTH_COOKIE_SECURE=true`.
