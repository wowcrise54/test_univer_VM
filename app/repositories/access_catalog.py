"""User and role catalog operations."""

from typing import Any

from ..persistence import connection


def has_users() -> bool:
    with connection.connect() as conn:
        return conn.execute("SELECT 1 FROM app_users LIMIT 1").fetchone() is not None


def seed_permissions(conn: Any, permissions: dict[str, tuple[str, str]]) -> None:
    keys = list(permissions)
    conn.execute(
        """INSERT INTO app_permissions(permission_key, domain, action, description)
           SELECT * FROM unnest(%s::text[], %s::text[], %s::text[], %s::text[])
           ON CONFLICT(permission_key) DO UPDATE SET
               domain=EXCLUDED.domain, action=EXCLUDED.action, description=EXCLUDED.description
           WHERE (app_permissions.domain, app_permissions.action, app_permissions.description)
              IS DISTINCT FROM (EXCLUDED.domain, EXCLUDED.action, EXCLUDED.description)""",
        (keys, [permissions[k][0] for k in keys], [k.split(".", 1)[1] for k in keys],
         [permissions[k][1] for k in keys]),
    )


def sync_role_permissions(conn: Any, role_id: int, keys: list[str]) -> None:
    conn.execute(
        """DELETE FROM app_role_permissions
           WHERE role_id=%s AND NOT (permission_key = ANY(%s::text[]))""",
        (role_id, keys),
    )
    conn.execute(
        """INSERT INTO app_role_permissions(role_id, permission_key)
           SELECT %s, unnest(%s::text[]) ON CONFLICT DO NOTHING""",
        (role_id, keys),
    )


def replace_user_roles(conn: Any, user_id: int, role_ids: list[int]) -> None:
    conn.execute("DELETE FROM app_user_roles WHERE user_id=%s", (user_id,))
    if role_ids:
        conn.execute(
            "INSERT INTO app_user_roles(user_id,role_id) SELECT %s, unnest(%s::bigint[])",
            (user_id, role_ids),
        )


def users_with_access(conn: Any) -> list[dict[str, Any]]:
    return conn.execute(
        """SELECT u.id, u.username, u.display_name, u.is_active, u.created_at, u.updated_at, u.last_login_at,
                  (SELECT jsonb_agg(jsonb_build_object(
                       'id', r.id, 'key', r.role_key, 'name', r.name, 'is_system', r.is_system)
                       ORDER BY r.is_system DESC, r.name)
                   FROM app_user_roles ur JOIN app_roles r ON r.id=ur.role_id
                   WHERE ur.user_id=u.id) AS roles,
                  ARRAY(SELECT DISTINCT rp.permission_key
                        FROM app_user_roles ur JOIN app_role_permissions rp ON rp.role_id=ur.role_id
                        WHERE ur.user_id=u.id ORDER BY rp.permission_key) AS permissions
           FROM app_users u ORDER BY u.username"""
    ).fetchall()


def roles_with_access(conn: Any) -> list[dict[str, Any]]:
    return conn.execute(
        """SELECT r.id, r.role_key AS key, r.name, r.description, r.is_system,
                  COUNT(DISTINCT ur.user_id) AS user_count,
                  ARRAY(SELECT permission_key FROM app_role_permissions rp
                        WHERE rp.role_id=r.id ORDER BY permission_key) AS permission_keys
           FROM app_roles r LEFT JOIN app_user_roles ur ON ur.role_id=r.id
           GROUP BY r.id ORDER BY r.is_system DESC, r.name"""
    ).fetchall()
