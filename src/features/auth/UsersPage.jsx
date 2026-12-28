import { useEffect, useMemo, useState } from "react";
import { api } from "../../api/client.js";
import {
  ActionMenu,
  Button,
  ConfirmDialog,
  Disclosure,
} from "../../shared/ui.jsx";
import {
  RoleAssignmentDialog,
  RoleChips,
  RolePicker,
} from "./RoleAssignment.jsx";
import { McpTokensTab } from "./McpTokensTab.jsx";

const EMPTY_USER = {
  username: "",
  display_name: "",
  password: "",
  role_ids: [],
};

export function UsersPage({ currentUser, showAlert }) {
  const [tab, setTab] = useState(() =>
    currentUser?.permissions?.includes("security.users.read")
      ? "users"
      : currentUser?.permissions?.includes("security.roles.read")
        ? "roles"
        : currentUser?.permissions?.includes("security.audit.read")
          ? "audit"
          : "mcp",
  );
  const [users, setUsers] = useState([]);
  const [roles, setRoles] = useState([]);
  const [permissions, setPermissions] = useState([]);
  const [audit, setAudit] = useState([]);
  const [form, setForm] = useState(EMPTY_USER);
  const canReadUsers = currentUser?.permissions?.includes(
    "security.users.read",
  );
  const canReadRoles = currentUser?.permissions?.includes(
    "security.roles.read",
  );
  const canReadAudit = currentUser?.permissions?.includes(
    "security.audit.read",
  );
  const canReadTokens = currentUser?.permissions?.includes(
    "security.mcp_tokens.read",
  );

  const load = async () => {
    const [userData, roleData, permissionData] = await Promise.all([
      canReadUsers ? api("/api/auth/users") : Promise.resolve({ rows: [] }),
      canReadRoles ? api("/api/auth/roles") : Promise.resolve({ rows: [] }),
      canReadRoles
        ? api("/api/auth/permissions")
        : Promise.resolve({ rows: [] }),
    ]);
    setUsers(userData.rows || []);
    setRoles(roleData.rows || []);
    setPermissions(permissionData.rows || []);
  };
  useEffect(() => {
    load().catch((error) =>
      showAlert(error.operatorMessage || error.message, "error"),
    );
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (tab === "audit" && canReadAudit)
      api("/api/auth/audit?limit=200")
        .then((value) => setAudit(value.rows || []))
        .catch((error) =>
          showAlert(error.operatorMessage || error.message, "error"),
        );
  }, [tab, canReadAudit, showAlert]);

  const mutate = async (request, success) => {
    try {
      await request();
      await load();
      if (success) showAlert(success, "success");
      return true;
    } catch (error) {
      showAlert(error.operatorMessage || error.message, "error");
      return false;
    }
  };

  if (!canReadUsers && !canReadRoles && !canReadAudit && !canReadTokens)
    return (
      <section className="panel">
        <p>Недостаточно прав.</p>
      </section>
    );
  return (
    <section
      className="panel users-page"
      aria-labelledby="workspace-title"
    >
      <nav className="access-tabs" aria-label="Управление доступом">
        {canReadUsers ? (
          <button
            className={tab === "users" ? "is-active" : ""}
            onClick={() => setTab("users")}
          >
            Пользователи
          </button>
        ) : null}
        {canReadRoles ? (
          <button
            className={tab === "roles" ? "is-active" : ""}
            onClick={() => setTab("roles")}
          >
            Роли
          </button>
        ) : null}
        {canReadAudit ? (
          <button
            className={tab === "audit" ? "is-active" : ""}
            onClick={() => setTab("audit")}
          >
            Аудит
          </button>
        ) : null}
        {canReadTokens ? (
          <button
            className={tab === "mcp" ? "is-active" : ""}
            onClick={() => setTab("mcp")}
          >
            Токены MCP
          </button>
        ) : null}
      </nav>
      {tab === "users" && canReadUsers ? (
        <UsersTab
          users={users}
          roles={roles}
          form={form}
          setForm={setForm}
          currentUser={currentUser}
          mutate={mutate}
        />
      ) : null}
      {tab === "roles" && canReadRoles ? (
        <RolesTab
          roles={roles}
          permissions={permissions}
          canManage={currentUser.permissions.includes("security.roles.manage")}
          mutate={mutate}
        />
      ) : null}
      {tab === "audit" && canReadAudit ? <AuditTab rows={audit} /> : null}
      {tab === "mcp" && canReadTokens ? (
        <McpTokensTab
          currentUser={currentUser}
          users={users}
          showAlert={showAlert}
        />
      ) : null}
    </section>
  );
}

function UsersTab({ users, roles, form, setForm, currentUser, mutate }) {
  const canManage = currentUser.permissions.includes("security.users.manage");
  const create = (event) => {
    event.preventDefault();
    mutate(
      () =>
        api("/api/auth/users", { method: "POST", body: JSON.stringify(form) }),
      "Пользователь создан.",
    );
    setForm(EMPTY_USER);
  };
  const [query, setQuery] = useState("");
  const [roleFilter, setRoleFilter] = useState("");
  const [editingId, setEditingId] = useState(null);
  const editing = users.find((user) => user.id === editingId);
  const [deletingId, setDeletingId] = useState(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const deleting = users.find((user) => user.id === deletingId);
  const deleteUser = async () => {
    setDeleteBusy(true);
    const target = deleting;
    try {
      const deleted = await mutate(
        () => api(`/api/auth/users/${target.id}`, { method: "DELETE" }),
        `Пользователь ${target.username} удалён.`,
      );
      if (deleted) setDeletingId(null);
    } finally {
      setDeleteBusy(false);
    }
  };
  const needle = query.trim().toLowerCase();
  const visibleUsers = users.filter(
    (user) =>
      (!needle ||
        `${user.display_name} ${user.username}`
          .toLowerCase()
          .includes(needle)) &&
      (!roleFilter ||
        (user.roles || []).some((role) => String(role.id) === roleFilter)),
  );
  const filterRoles = roles.length
    ? roles
    : [
        ...new Map(
          users
            .flatMap((user) => user.roles || [])
            .map((role) => [role.id, role]),
        ).values(),
      ];
  const saveRoles = (user, roleIds) =>
    mutate(
      () =>
        api(`/api/auth/users/${user.id}`, {
          method: "PATCH",
          body: JSON.stringify({ role_ids: roleIds }),
        }),
      `Роли пользователя ${user.username} обновлены.`,
    );
  return (
    <div className="access-tab-panel">
      {canManage ? (
        <Disclosure
          title="Новый пользователь"
        >
          <form className="user-create-form" onSubmit={create}>
            <label>
              <span>Логин</span>
              <input
                value={form.username}
                onChange={(event) =>
                  setForm({ ...form, username: event.target.value })
                }
                required
                minLength="3"
              />
            </label>
            <label>
              <span>Имя</span>
              <input
                value={form.display_name}
                onChange={(event) =>
                  setForm({ ...form, display_name: event.target.value })
                }
                required
              />
            </label>
            <label>
              <span>Пароль</span>
              <input
                type="password"
                value={form.password}
                onChange={(event) =>
                  setForm({ ...form, password: event.target.value })
                }
                required
                minLength="12"
                placeholder="Не короче 12 символов"
                autoComplete="new-password"
              />
            </label>
            <RolePicker
              roles={roles}
              value={form.role_ids}
              onChange={(roleIds) => setForm({ ...form, role_ids: roleIds })}
            />
            <div className="user-create-form__actions">
              <Button type="submit" disabled={!form.role_ids.length}>
                Создать
              </Button>
            </div>
          </form>
        </Disclosure>
      ) : null}
      <div className="users-toolbar">
        <input
          type="search"
          aria-label="Поиск пользователя"
          placeholder="Имя или логин"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        <select
          aria-label="Фильтр по роли"
          value={roleFilter}
          onChange={(event) => setRoleFilter(event.target.value)}
        >
          <option value="">Все роли</option>
          {filterRoles.map((role) => (
            <option key={role.id} value={role.id}>
              {role.name}
            </option>
          ))}
        </select>
        <span className="users-toolbar__count">
          {visibleUsers.length} из {users.length}
        </span>
      </div>
      <div className="table-shell">
        <table className="action-table">
          <thead>
            <tr>
              <th>Пользователь</th>
              <th>Роли</th>
              <th>Состояние</th>
              <th>Последний вход</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {visibleUsers.map((user) => {
              const isSelf = user.id === currentUser.id;
              return (
                <tr key={user.id}>
                  <td>
                    <strong>{user.display_name}</strong>
                    <small>
                      {user.username}
                      {isSelf ? " · это вы" : ""}
                    </small>
                  </td>
                  <td data-label="Роли">
                    <RoleChips roles={user.roles} />
                  </td>
                  <td data-label="Состояние">{user.is_active ? "Активен" : "Отключён"}</td>
                  <td data-label="Последний вход">
                    {user.last_login_at
                      ? new Date(user.last_login_at).toLocaleString("ru-RU")
                      : "—"}
                  </td>
                  <td>
                    {canManage ? (
                      <div className="user-row-actions">
                        <Button
                          variant="secondary"
                          disabled={isSelf || !roles.length}
                          title={
                            isSelf
                              ? "Свои роли может изменить другой администратор"
                              : undefined
                          }
                          aria-label={`Изменить роли: ${user.display_name}`}
                          onClick={() => setEditingId(user.id)}
                        >
                          Роли
                        </Button>
                        <Button
                          variant="secondary"
                          disabled={isSelf}
                          onClick={() =>
                            mutate(() =>
                              api(`/api/auth/users/${user.id}`, {
                                method: "PATCH",
                                body: JSON.stringify({
                                  is_active: !user.is_active,
                                }),
                              }),
                            )
                          }
                        >
                          {user.is_active ? "Отключить" : "Включить"}
                        </Button>
                        {!isSelf ? (
                          <Button
                            variant="tiny-danger"
                            aria-label={`Удалить пользователя: ${user.display_name}`}
                            onClick={() => setDeletingId(user.id)}
                          >
                            Удалить
                          </Button>
                        ) : null}
                      </div>
                    ) : null}
                  </td>
                </tr>
              );
            })}
            {!visibleUsers.length ? (
              <tr>
                <td colSpan={5} className="users-empty">
                  Никого не найдено.
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>
      {editing ? (
        <RoleAssignmentDialog
          key={editing.id}
          user={editing}
          roles={roles}
          onClose={() => setEditingId(null)}
          onSave={(roleIds) => saveRoles(editing, roleIds)}
        />
      ) : null}
      <ConfirmDialog
        open={Boolean(deleting)}
        title="Удалить пользователя?"
        description={
          deleting
            ? `Учётная запись «${deleting.display_name}» (${deleting.username}) будет удалена без возможности восстановления.`
            : ""
        }
        impact={[
          "Роли и активные сессии пользователя будут удалены",
          "Пользователь LDAP при следующем входе получит новую учётную запись с ролью по умолчанию; чтобы закрыть доступ, отключите его",
        ]}
        requireText={deleting?.username || ""}
        confirmLabel="Удалить пользователя"
        busy={deleteBusy}
        onClose={() => setDeletingId(null)}
        onConfirm={deleteUser}
      />
    </div>
  );
}

function RolesTab({ roles, permissions, canManage, mutate }) {
  const [selectedId, setSelectedId] = useState(null);
  const selected = roles.find((role) => role.id === selectedId) || roles[0];
  const [draft, setDraft] = useState(null);
  const [clone, setClone] = useState({
    source_role_id: "",
    name: "",
    description: "",
  });
  const [deleteOpen, setDeleteOpen] = useState(false);
  useEffect(() => {
    if (selected) {
      setSelectedId(selected.id);
      setDraft({
        name: selected.name,
        description: selected.description,
        permission_keys: selected.permission_keys,
      });
    }
  }, [selected?.id]); // eslint-disable-line react-hooks/exhaustive-deps
  const grouped = useMemo(
    () =>
      Object.groupBy
        ? Object.groupBy(permissions, (item) => item.domain)
        : permissions.reduce(
            (all, item) => ({
              ...all,
              [item.domain]: [...(all[item.domain] || []), item],
            }),
            {},
          ),
    [permissions],
  );
  if (!selected || !draft) return <p>Роли не найдены.</p>;
  const toggle = (key) =>
    setDraft({
      ...draft,
      permission_keys: draft.permission_keys.includes(key)
        ? draft.permission_keys.filter((item) => item !== key)
        : [...draft.permission_keys, key],
    });
  return (
    <div className="roles-layout">
      <aside className="role-list">
        {roles.map((role) => (
          <button
            key={role.id}
            className={role.id === selected.id ? "is-active" : ""}
            onClick={() => setSelectedId(role.id)}
          >
            <strong>{role.name}</strong>
            <span>
              {role.user_count} пользователей · {role.permission_keys.length}{" "}
              прав
            </span>
          </button>
        ))}
      </aside>
      <div className="role-editor">
        <div className="role-editor__header">
          <label>
            <span>Название</span>
            <input
              value={draft.name}
              disabled={selected.is_system || !canManage}
              onChange={(event) =>
                setDraft({ ...draft, name: event.target.value })
              }
            />
          </label>
          <label>
            <span>Описание</span>
            <input
              value={draft.description}
              disabled={selected.is_system || !canManage}
              onChange={(event) =>
                setDraft({ ...draft, description: event.target.value })
              }
            />
          </label>
        </div>
        {selected.is_system ? (
          <p className="role-notice">
            Системная роль неизменяема. Клонируйте её для особого набора прав.
          </p>
        ) : null}
        <div className="permission-groups">
          {Object.entries(grouped).map(([domain, items]) => (
            <fieldset key={domain}>
              <legend>{domain}</legend>
              {items.map((permission) => (
                <label key={permission.key} title={permission.key}>
                  <input
                    type="checkbox"
                    checked={draft.permission_keys.includes(permission.key)}
                    disabled={selected.is_system || !canManage}
                    onChange={() => toggle(permission.key)}
                  />
                  <span>{permission.description || permission.key}</span>
                </label>
              ))}
            </fieldset>
          ))}
        </div>
        {!selected.is_system && canManage ? (
          <div className="role-actions">
            <Button
              onClick={() =>
                mutate(
                  () =>
                    api(`/api/auth/roles/${selected.id}`, {
                      method: "PATCH",
                      body: JSON.stringify(draft),
                    }),
                  "Роль сохранена.",
                )
              }
            >
              Сохранить
            </Button>
            <ActionMenu label="Ещё">
              <Button variant="tiny-danger" onClick={() => setDeleteOpen(true)}>
                Удалить роль
              </Button>
            </ActionMenu>
          </div>
        ) : null}
        {canManage ? (
          <Disclosure
            title="Клонировать роль"
          >
            <form
              className="role-clone"
              onSubmit={(event) => {
                event.preventDefault();
                mutate(
                  () =>
                    api("/api/auth/roles/clone", {
                      method: "POST",
                      body: JSON.stringify({
                        ...clone,
                        source_role_id: Number(clone.source_role_id),
                      }),
                    }),
                  "Роль создана.",
                );
                setClone({ source_role_id: "", name: "", description: "" });
              }}
            >
              <select
                required
                value={clone.source_role_id}
                onChange={(event) =>
                  setClone({ ...clone, source_role_id: event.target.value })
                }
              >
                <option value="">Исходная роль</option>
                {roles.map((role) => (
                  <option key={role.id} value={role.id}>
                    {role.name}
                  </option>
                ))}
              </select>
              <input
                required
                value={clone.name}
                onChange={(event) =>
                  setClone({ ...clone, name: event.target.value })
                }
                placeholder="Название новой роли"
              />
              <Button type="submit">Клонировать</Button>
            </form>
          </Disclosure>
        ) : null}
        <ConfirmDialog
          open={deleteOpen}
          title="Удалить роль?"
          description={`Роль «${selected.name}» будет удалена. Пользователи потеряют права, полученные только через неё.`}
          requireText={selected.name}
          confirmLabel="Удалить роль"
          onClose={() => setDeleteOpen(false)}
          onConfirm={() =>
            mutate(
              () => api(`/api/auth/roles/${selected.id}`, { method: "DELETE" }),
              "Роль удалена.",
            ).finally(() => setDeleteOpen(false))
          }
        />
      </div>
    </div>
  );
}

function AuditTab({ rows }) {
  return (
    <div className="table-shell">
      <table>
        <thead>
          <tr>
            <th>Время</th>
            <th>Пользователь</th>
            <th>Событие</th>
            <th>Решение</th>
            <th>Разрешение / цель</th>
          </tr>
        </thead>
        <tbody>
          {!rows.length ? (
            <tr>
              <td colSpan={5} className="users-empty">
                Событий нет.
              </td>
            </tr>
          ) : null}
          {rows.map((row) => (
            <tr key={row.id}>
              <td>{new Date(row.created_at).toLocaleString("ru-RU")}</td>
              <td>{row.actor_username || "—"}</td>
              <td>{row.event_type}</td>
              <td>
                <span
                  className={`audit-decision audit-decision--${row.decision}`}
                >
                  {row.decision === "allow" ? "Разрешено" : "Отклонено"}
                </span>
              </td>
              <td>
                <code>{row.permission_key || "—"}</code>
                <small>{row.target_id || ""}</small>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
