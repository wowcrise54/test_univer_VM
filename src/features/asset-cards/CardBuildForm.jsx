import { formatCount } from "../../shared/format.js";
import { Button, Disclosure, Field, Toggle } from "../../shared/ui.jsx";

export function CardBuildForm({
  form,
  templates,
  canBuildAssetCards,
  update,
  collection,
  assetCardJobActive,
  assetCardBatchActive,
  busy,
  defaults,
}) {
  const {
    assetRefreshTemplates,
    selectedRefreshTemplateId,
    setSelectedRefreshTemplateId,
    assetRefreshTemplatesError,
  } = templates;
  const {
    filteredCandidates,
    queryAssets,
    buildCard,
    batchAssetIds,
    batchAssetIdsValid,
    buildCardBatch,
  } = collection;
  return (
    <>
      {canBuildAssetCards ? (
        <Disclosure className="asset-card-build" title="Сбор из MP VM">
          <Disclosure
            title="Обновление карточек из MP VM"
            meta={selectedRefreshTemplateId ? "Шаблон выбран" : "Не настроено"}
          >
            <Field label="Задача MP VM для обновления карточек">
              <select
                value={selectedRefreshTemplateId}
                onChange={(event) =>
                  setSelectedRefreshTemplateId(event.target.value)
                }
              >
                <option value="">Выберите задачу-шаблон</option>
                {assetRefreshTemplates.map((task) => (
                  <option key={task.mp_task_id} value={task.mp_task_id}>
                    {task.name || task.mp_task_id}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Параллельных обновлений">
              <input
                type="number"
                min="1"
                max={defaults?.asset_card_refresh_workers || 10}
                value={form.asset_refresh_parallelism}
                onChange={(event) =>
                  update("asset_refresh_parallelism", event.target.value)
                }
              />
            </Field>
            {assetRefreshTemplatesError ? (
              <small className="error-text">
                Не удалось загрузить задачи-шаблоны:{" "}
                {assetRefreshTemplatesError}
              </small>
            ) : assetRefreshTemplates.length === 0 ? (
              <small className="error-text">
                В MP VM не найдено задач с заполненными scope и scanner profile.
                Создайте такую задачу перед массовым обновлением карточек.
              </small>
            ) : null}
          </Disclosure>
          <Field label="PDQL-запрос активов">
            <textarea
              className="code-input"
              rows={4}
              value={form.pdql}
              onChange={(event) => update("pdql", event.target.value)}
            />
          </Field>
          <Disclosure
            title="Параметры поиска"
            meta={
              form.group_ids || form.asset_ids
                ? "Есть ограничения"
                : "По умолчанию"
            }
          >
            <div className="form-grid form-grid--four">
              <Field label="Часовой пояс">
                <input
                  value={form.utc_offset}
                  onChange={(event) => update("utc_offset", event.target.value)}
                />
              </Field>
              <Field label="Группы">
                <input
                  value={form.group_ids}
                  onChange={(event) => update("group_ids", event.target.value)}
                  placeholder="ID через запятую"
                />
              </Field>
              <Field label="Активы">
                <input
                  value={form.asset_ids}
                  onChange={(event) => update("asset_ids", event.target.value)}
                  placeholder="ID через запятую"
                />
              </Field>
              <Field label="Сколько загрузить">
                <input
                  value={form.asset_limit}
                  onChange={(event) =>
                    update("asset_limit", event.target.value)
                  }
                  type="number"
                  min="1"
                  max="50000"
                />
              </Field>
              <Field label="Размер пачки">
                <input
                  value={form.batch_size}
                  onChange={(event) => update("batch_size", event.target.value)}
                  type="number"
                  min="1"
                  max="10000"
                />
              </Field>
              <Toggle
                label="Включая вложенные группы"
                checked={form.include_nested_groups}
                onChange={(value) => update("include_nested_groups", value)}
              />
            </div>
          </Disclosure>
          <div className="action-row">
            <Button busy={busy.assetCandidateQuery} onClick={queryAssets}>
              Найти активы
            </Button>
            <div className="inline-metric">
              Найдено: <span>{formatCount(filteredCandidates.length)}</span>
            </div>
          </div>

          <div className="asset-card-builder">
            <div className="asset-card-build-primary">
              <Field label="ID актива">
                <input
                  value={form.selected_asset_id}
                  onChange={(event) =>
                    update("selected_asset_id", event.target.value)
                  }
                  placeholder="ID из списка или вручную"
                />
              </Field>
              <Button
                busy={busy.assetCardBuild}
                disabled={assetCardJobActive || assetCardBatchActive}
                onClick={buildCard}
              >
                Собрать карточку
              </Button>
            </div>
            <Disclosure
              title="Параметры сборки"
              meta={form.save_to_db ? "Сохранить в БД" : "Без сохранения"}
            >
              <Field label="PDQL уязвимостей Docker-контейнеров">
                <textarea
                  className="code-input"
                  rows={6}
                  value={form.docker_vulnerability_pdql}
                  onChange={(event) =>
                    update("docker_vulnerability_pdql", event.target.value)
                  }
                />
              </Field>
              <div className="form-grid form-grid--two form-grid--spaced">
                <Field label="Момент времени (Unix)">
                  <input
                    value={form.timeline_timestamp}
                    onChange={(event) =>
                      update("timeline_timestamp", event.target.value)
                    }
                    type="number"
                    placeholder="Сейчас"
                  />
                </Field>
                <Field label="Лимит запроса коллекции">
                  <input
                    value={form.limit_per_collection}
                    onChange={(event) =>
                      update("limit_per_collection", event.target.value)
                    }
                    type="number"
                    min="1"
                    max="5000"
                  />
                </Field>
                <Field label="Максимум элементов коллекции">
                  <input
                    value={form.max_items_per_collection}
                    aria-describedby="asset-card-limit-help"
                    onChange={(event) =>
                      update("max_items_per_collection", event.target.value)
                    }
                    type="number"
                    min="1"
                    max="50000"
                  />
                </Field>
                <Field label="Глубина обхода">
                  <input
                    value={form.max_depth}
                    onChange={(event) =>
                      update("max_depth", event.target.value)
                    }
                    type="number"
                    min="0"
                    max="64"
                  />
                </Field>
                <Toggle
                  label="Сохранить карточку локально"
                  checked={form.save_to_db}
                  onChange={(value) => update("save_to_db", value)}
                />
              </div>
              <small id="asset-card-limit-help">
                При значении 5000 загружаются все страницы коллекции. Другие
                значения ограничивают общее число элементов. Неполная карточка
                не заменяет сохранённую и не разрешает удаление из MP VM.
              </small>
            </Disclosure>
          </div>

          <Disclosure
            title="Пакетная сборка"
            meta={
              batchAssetIds.length
                ? `Выбрано: ${batchAssetIds.length}`
                : "Не выбрано"
            }
          >
            <Field label="ID активов для пакетной сборки" wide>
              <textarea
                rows={4}
                value={form.batch_asset_ids}
                onChange={(event) =>
                  update("batch_asset_ids", event.target.value)
                }
                placeholder="До двух ID, по одному в строке"
                aria-describedby="asset-card-batch-help"
              />
            </Field>
            <small
              id="asset-card-batch-help"
              className={batchAssetIds.length > 2 ? "error-text" : undefined}
            >
              Выбрано: {formatCount(batchAssetIds.length)} из 2
              {batchAssetIds.length > 2 ? ". Удалите лишние значения." : ""}
            </small>
            <div className="action-row">
              <Button
                busy={busy.assetCardBatchBuild}
                disabled={
                  !batchAssetIdsValid ||
                  assetCardJobActive ||
                  assetCardBatchActive
                }
                onClick={buildCardBatch}
              >
                Собрать выбранные карточки
              </Button>
            </div>
          </Disclosure>
        </Disclosure>
      ) : null}
    </>
  );
}
