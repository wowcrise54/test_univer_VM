import { formatDate } from "../../shared/format.js";

const labels = {
  unknown: "Требуется ручная сверка",
  submitted: "Ожидается ответ MP VM",
  completed: "Удаление подтверждено",
  failed: "MP VM сообщил об ошибке",
  awaiting_auth: "Требуется подключение владельца",
  endpoint_changed: "Изменился адрес MP VM",
  unavailable: "Сервис недоступен",
};

export function RemovalChecks({ rows }) {
  if (!rows?.length) return null;
  return (
    <details>
      <summary>Сверка удалений в MP VM</summary>
      <p>
        Показано до 50 запросов. Если номер операции неизвестен, проверьте
        историю MP VM по активам и времени. Система не отправляет удаление
        повторно.
      </p>
      <div className="jobs-scroll">
        <table>
          <thead>
            <tr>
              <th>Отправка</th>
              <th>Запрос</th>
              <th>Активы</th>
              <th>Операция MP VM</th>
              <th>Состояние</th>
              <th>Проверок</th>
              <th>Последняя проверка</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.request_key}>
                <td>{formatDate(row.created_at)}</td>
                <td>{row.request_key}</td>
                <td>{row.asset_ids.join(", ")}</td>
                <td>{row.operation_id || "Неизвестна"}</td>
                <td>
                  {row.manual_review
                    ? labels.unknown
                    : labels[row.result] || labels[row.state]}
                </td>
                <td>{row.checks}</td>
                <td>{row.checked_at ? formatDate(row.checked_at) : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}
