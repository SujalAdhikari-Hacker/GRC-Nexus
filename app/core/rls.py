"""PostgreSQL row-level security (RLS) for department-owned records.

The application already scopes querysets in Python, but a single missed
``filter()`` must not be able to leak another department's row. These policies
are the database-level backstop.

Design
------
* Django connections start with ``app.bypass_rls = 'on'`` (via the
  ``OPTIONS`` connection setting) so migrations, management commands and
  tests can create/read data across departments.
* :class:`core.middleware.RLSMiddleware` sets ``app.bypass_rls = 'off'`` for
  every authenticated non-superuser request, together with
  ``app.department_id`` and ``app.user_id``. The values are reset afterwards.
* A row is visible when it belongs to the current department, is explicitly
  shared (controls), is granted through django-guardian, or is a notification
  addressed to the current user.
* Per-user MFA rows (TOTP secret and hashed backup codes) are visible only to
  their owner; superusers retain the bypass.
* ``core_user`` is deliberately excluded: authentication and identity lookups
  must remain available before a department context exists.
* Org-wide ``RiskAppetite`` rows (``department_id IS NULL``) stay visible.

The policies are installed by migration ``core.0011_enable_rls`` and can be
re-applied with ``python manage.py enable_rls``. They require PostgreSQL; the
middleware is a no-op on other backends.
"""
from contextlib import contextmanager

from django.contrib.auth import get_user_model
from django.db import connection as default_connection

from .permissions import SHAREABLE_MODELS


@contextmanager
def rls_bypass_for_id_generation(connection=None):
    """Temporarily enable ``app.bypass_rls`` only while allocating a table-wide sequential reference ID."""
    conn = connection or default_connection
    if conn.vendor != 'postgresql':
        yield
        return

    prev = 'off'
    with conn.cursor() as cursor:
        cursor.execute("SELECT current_setting('app.bypass_rls', true)")
        row = cursor.fetchone()
        if row and row[0]:
            prev = row[0]
        cursor.execute("SELECT set_config('app.bypass_rls', 'on', false)")
    try:
        yield
    finally:
        if not conn.needs_rollback:
            with conn.cursor() as cursor:
                cursor.execute("SELECT set_config('app.bypass_rls', %s, false)", [prev])


def next_sequential_ref(model_cls, field_name: str, prefix: str, width: int = 4) -> str:
    """Allocate the next unique ``<prefix><zero-padded int>`` across all tenants cleanly under PostgreSQL RLS."""
    with rls_bypass_for_id_generation():
        existing = model_cls.objects.filter(
            **{f'{field_name}__startswith': prefix}
        ).values_list(field_name, flat=True)
        max_num = 0
        plen = len(prefix)
        for val in existing:
            if not val:
                continue
            suffix = val[plen:]
            try:
                num = int(suffix)
                if num > max_num:
                    max_num = num
            except (ValueError, TypeError):
                continue
        next_num = max_num + 1
        while model_cls.objects.filter(**{field_name: f'{prefix}{next_num:0{width}d}'}).exists():
            next_num += 1
        return f'{prefix}{next_num:0{width}d}'

# Tables that must never be filtered by tenant/department RLS.
EXCLUDED_TABLES = {
    'core_user',
    'core_historicaluser',
    'organizations',
    'core_historicalorganization',
    'organizations_assigned_frameworks',
    'organization_members',
    'core_historicalorganizationmember',
    'core_department',
    'core_historicaldepartment',
    'core_auditlog',
    'policies_policy_applies_to_departments',
}

# Keep this in step with core.permissions.SHAREABLE_MODELS: an object grant
# that the Python scoping layer honours must also be honoured by RLS.
SHAREABLE_LABELS = set(SHAREABLE_MODELS)

POLICY_NAME = 'grc_dept_isolation'
OVERSIGHT_POLICY_NAME = 'grc_org_oversight_read'
OVERSIGHT_EXCLUDED_TABLES = {
    'core_usermfa',
    'core_notification',
    'core_historicalnotification',
    'ai_assistant_aichatmessage',
}


def _model_label(table_name):
    """Map a table (including a simple-history table) to ``app.model``."""
    base = table_name.replace('_historical', '_')
    if '_' not in base:
        return base
    app_label, model = base.split('_', 1)
    return f'{app_label}.{model}'


def _columns(cursor):
    cursor.execute(
        """
        SELECT table_name, column_name
        FROM information_schema.columns
        WHERE table_schema = 'public'
          AND column_name IN (
              'owner_dept_id', 'department_id', 'recipient_id', 'is_shared',
              'user_id', 'organization_id'
          )
        """
    )
    columns = {}
    for table, column in cursor.fetchall():
        columns.setdefault(table, set()).add(column)
    return columns


def _base_tables(cursor):
    cursor.execute(
        """
        SELECT table_name
        FROM information_schema.tables
        WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
        """
    )
    return {row[0] for row in cursor.fetchall()}


def _dept_expression(table, columns, bypass, dept, user):
    label = _model_label(table)
    if 'owner_dept_id' in columns:
        parts = [bypass, f'owner_dept_id = {dept}']
        if 'is_shared' in columns:
            parts.append('is_shared = true')
        if 'recipient_id' in columns:
            parts.append(f'recipient_id = {user}')
        if label in SHAREABLE_LABELS:
            parts.append(f"grc_can_access('{label}', id)")
        if table == 'policies_policy':
            parts.append(
                'NOT EXISTS ('
                'SELECT 1 FROM policies_policy_applies_to_departments p '
                'WHERE p.policy_id = policies_policy.id)'
            )
            parts.append(
                'EXISTS ('
                'SELECT 1 FROM policies_policy_applies_to_departments p '
                'WHERE p.policy_id = policies_policy.id '
                f'AND p.department_id = {dept})'
            )
        return ' OR '.join(parts)

    if 'department_id' in columns:
        parts = [bypass, f'department_id = {dept}']
        if label == 'risks.riskappetite':
            parts.append('department_id IS NULL')
        return ' OR '.join(parts)

    return None


_SHARED_DEFAULT_CATEGORY_TABLES = {
    'assets_assetcategory',
    'assets_historicalassetcategory',
    'risks_riskcategory',
    'risks_historicalriskcategory',
    'policies_policycategory',
    'policies_historicalpolicycategory',
}


def _expression(table, columns):
    bypass = "current_setting('app.bypass_rls', true) = 'on'"
    dept = "nullif(current_setting('app.department_id', true), '')::bigint"
    user = "nullif(current_setting('app.user_id', true), '')::bigint"
    org = "nullif(current_setting('app.organization_id', true), '')::bigint"

    # Per-user MFA secrets/backup codes and AI chat transcripts are strictly
    # owner-only in SQL. Org admins inspect non-secret MFA status via the
    # narrow SECURITY DEFINER function ``grc_org_mfa_status``.
    if table in ('core_usermfa', 'ai_assistant_aichatmessage') and 'user_id' in columns:
        return f'{bypass} OR user_id = {user}'

    if table in _SHARED_DEFAULT_CATEGORY_TABLES and 'organization_id' in columns:
        return f'{bypass} OR organization_id IS NULL OR grc_can_access_org(organization_id)'

    if 'organization_id' in columns:
        tenant_guard = f"grc_can_access_org(organization_id)"
        legacy_clause = _dept_expression(table, columns, bypass, dept, user)
        if legacy_clause:
            legacy_guard = f'(organization_id IS NULL AND {org} IS NULL AND ({legacy_clause}))'
            return f'{bypass} OR {tenant_guard} OR {legacy_guard}'
        return f'{bypass} OR {tenant_guard}'

    return _dept_expression(table, columns, bypass, dept, user)


def build_statements(connection=None):
    """Return the SQL statements needed to install the policies."""
    connection = connection or default_connection
    statements = []
    with connection.cursor() as cursor:
        columns = _columns(cursor)
        tables = _base_tables(cursor)

    # The project uses a custom user model, so the groups M2M table is
    # ``core_user_groups`` rather than ``auth_user_groups``. Derive it instead
    # of hard-coding so a future user-model move does not silently break RLS.
    groups_table = (
        get_user_model()._meta.get_field('groups').remote_field.through._meta.db_table
    )
    statements.append(
        f"""
        CREATE OR REPLACE FUNCTION grc_can_access(p_table text, p_pk bigint)
        RETURNS boolean
        LANGUAGE sql
        STABLE
        AS $$
            SELECT EXISTS (
                SELECT 1
                FROM guardian_userobjectpermission uop
                JOIN django_content_type ct ON ct.id = uop.content_type_id
                WHERE uop.user_id =
                      nullif(current_setting('app.user_id', true), '')::bigint
                  AND ct.app_label || '.' || ct.model = p_table
                  AND uop.object_pk = p_pk::text
            ) OR EXISTS (
                SELECT 1
                FROM guardian_groupobjectpermission gop
                JOIN django_content_type ct ON ct.id = gop.content_type_id
                JOIN "{groups_table}" ug ON ug.group_id = gop.group_id
                WHERE ug.user_id =
                      nullif(current_setting('app.user_id', true), '')::bigint
                  AND ct.app_label || '.' || ct.model = p_table
                  AND gop.object_pk = p_pk::text
            );
        $$
        """
    )

    statements.append(
        """
        CREATE OR REPLACE FUNCTION grc_can_access_org(p_org_id bigint)
        RETURNS boolean
        LANGUAGE sql
        STABLE
        AS $$
            SELECT p_org_id IS NOT NULL AND (
                (
                    nullif(current_setting('app.organization_id', true), '') IS NOT NULL
                    AND p_org_id = nullif(current_setting('app.organization_id', true), '')::bigint
                    AND (
                        current_setting('app.bypass_rls', true) = 'on'
                        OR EXISTS (
                            SELECT 1 FROM organization_members om
                            WHERE om.user_id = nullif(current_setting('app.user_id', true), '')::bigint
                              AND om.organization_id = p_org_id
                        )
                        OR EXISTS (
                            SELECT 1 FROM organizations o
                            WHERE o.id = p_org_id
                              AND o.created_by_auditor_id = nullif(current_setting('app.user_id', true), '')::bigint
                        )
                    )
                ) OR (
                    nullif(current_setting('app.organization_id', true), '') IS NULL
                    AND (
                        EXISTS (
                            SELECT 1 FROM organization_members om
                            WHERE om.user_id = nullif(current_setting('app.user_id', true), '')::bigint
                              AND om.organization_id = p_org_id
                        )
                        OR EXISTS (
                            SELECT 1 FROM organizations o
                            WHERE o.id = p_org_id
                              AND o.created_by_auditor_id = nullif(current_setting('app.user_id', true), '')::bigint
                        )
                    )
                )
            );
        $$
        """
    )

    statements.append(
        """
        CREATE OR REPLACE FUNCTION grc_org_mfa_status(p_org_id bigint)
        RETURNS TABLE(
            user_id bigint,
            enabled boolean,
            confirmed_at timestamptz,
            last_used_at timestamptz
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_prev_bypass text;
        BEGIN
            IF current_setting('app.is_org_admin', true) <> 'on'
               OR p_org_id IS NULL
               OR nullif(current_setting('app.organization_id', true), '')::bigint IS DISTINCT FROM p_org_id
            THEN
                RETURN;
            END IF;

            v_prev_bypass := current_setting('app.bypass_rls', true);
            PERFORM set_config('app.bypass_rls', 'on', true);
            BEGIN
                RETURN QUERY
                SELECT m.user_id, m.enabled, m.confirmed_at, m.last_used_at
                FROM core_usermfa m
                JOIN core_user u ON u.id = m.user_id
                WHERE u.is_superuser = false
                  AND (
                      EXISTS (
                          SELECT 1 FROM organization_members om
                          WHERE om.user_id = m.user_id AND om.organization_id = p_org_id
                      )
                      OR EXISTS (
                          SELECT 1 FROM core_department d
                          WHERE d.id = u.department_id AND d.organization_id = p_org_id
                      )
                  );
            EXCEPTION WHEN OTHERS THEN
                PERFORM set_config('app.bypass_rls', COALESCE(NULLIF(v_prev_bypass, ''), 'off'), true);
                RAISE;
            END;
            PERFORM set_config('app.bypass_rls', COALESCE(NULLIF(v_prev_bypass, ''), 'off'), true);
        END;
        $$
        """
    )
    statements.append(
        """
        CREATE OR REPLACE FUNCTION grc_org_admin_delete_mfa(p_org_id bigint, p_target_user_id bigint)
        RETURNS integer
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            deleted_count integer := 0;
            v_prev_bypass text;
        BEGIN
            IF current_setting('app.is_org_admin', true) <> 'on'
               OR p_org_id IS NULL
               OR p_target_user_id IS NULL
               OR nullif(current_setting('app.organization_id', true), '')::bigint IS DISTINCT FROM p_org_id
            THEN
                RETURN 0;
            END IF;

            IF NOT EXISTS (
                SELECT 1
                FROM core_user u
                WHERE u.id = p_target_user_id
                  AND u.is_superuser = false
                  AND (
                      EXISTS (
                          SELECT 1 FROM organization_members om
                          WHERE om.user_id = p_target_user_id AND om.organization_id = p_org_id
                      )
                      OR EXISTS (
                          SELECT 1 FROM core_department d
                          WHERE d.id = u.department_id AND d.organization_id = p_org_id
                      )
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM organization_members om2
                      WHERE om2.user_id = p_target_user_id AND om2.organization_id <> p_org_id
                  )
            ) THEN
                RETURN 0;
            END IF;

            v_prev_bypass := current_setting('app.bypass_rls', true);
            PERFORM set_config('app.bypass_rls', 'on', true);
            BEGIN
                DELETE FROM core_usermfa WHERE user_id = p_target_user_id;
                GET DIAGNOSTICS deleted_count = ROW_COUNT;
            EXCEPTION WHEN OTHERS THEN
                PERFORM set_config('app.bypass_rls', COALESCE(NULLIF(v_prev_bypass, ''), 'off'), true);
                RAISE;
            END;
            PERFORM set_config('app.bypass_rls', COALESCE(NULLIF(v_prev_bypass, ''), 'off'), true);
            RETURN deleted_count;
        END;
        $$
        """
    )

    for table in sorted(tables):
        if table in EXCLUDED_TABLES:
            if table != 'core_auditlog':
                statements.extend([
                    f'DROP POLICY IF EXISTS {POLICY_NAME} ON "{table}"',
                    f'DROP POLICY IF EXISTS {OVERSIGHT_POLICY_NAME} ON "{table}"',
                    f'ALTER TABLE "{table}" NO FORCE ROW LEVEL SECURITY',
                    f'ALTER TABLE "{table}" DISABLE ROW LEVEL SECURITY',
                ])
            continue
        table_columns = columns.get(table, set())
        expression = _expression(table, table_columns)
        if not expression:
            continue
        statements.extend([
            f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY',
            f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY',
            f'DROP POLICY IF EXISTS {POLICY_NAME} ON "{table}"',
            f'DROP POLICY IF EXISTS {OVERSIGHT_POLICY_NAME} ON "{table}"',
            (
                f'CREATE POLICY {POLICY_NAME} ON "{table}" FOR ALL '
                f'USING ({expression}) WITH CHECK ({expression})'
            ),
        ])
        if table not in OVERSIGHT_EXCLUDED_TABLES:
            if 'organization_id' in table_columns:
                oversight_expr = (
                    "current_setting('app.org_read', true) = 'on' AND ("
                    "(organization_id IS NULL AND nullif(current_setting('app.organization_id', true), '') IS NULL) "
                    "OR grc_can_access_org(organization_id))"
                )
            else:
                oversight_expr = "current_setting('app.org_read', true) = 'on'"
            statements.append(
                f'CREATE POLICY {OVERSIGHT_POLICY_NAME} ON "{table}" FOR SELECT '
                f'USING ({oversight_expr})'
            )
    if 'core_auditlog' in tables:
        statements.extend([
            'ALTER TABLE "core_auditlog" ENABLE ROW LEVEL SECURITY',
            'ALTER TABLE "core_auditlog" FORCE ROW LEVEL SECURITY',
            f'DROP POLICY IF EXISTS {POLICY_NAME} ON "core_auditlog"',
            f'DROP POLICY IF EXISTS {OVERSIGHT_POLICY_NAME} ON "core_auditlog"',
            'DROP POLICY IF EXISTS grc_auditlog_insert ON "core_auditlog"',
            'DROP POLICY IF EXISTS grc_auditlog_super_read ON "core_auditlog"',
            'DROP POLICY IF EXISTS grc_auditlog_super_update ON "core_auditlog"',
            'CREATE POLICY grc_auditlog_insert ON "core_auditlog" FOR INSERT WITH CHECK (true)',
            (
                'CREATE POLICY grc_auditlog_super_read ON "core_auditlog" FOR SELECT '
                "USING ("
                "current_setting('app.bypass_rls', true) = 'on' "
                "OR (current_setting('app.is_org_admin', true) = 'on' "
                "AND organization_id IS NOT NULL "
                "AND grc_can_access_org(organization_id))"
                ")"
            ),
            (
                'CREATE POLICY grc_auditlog_super_update ON "core_auditlog" FOR UPDATE '
                "USING (current_setting('app.bypass_rls', true) = 'on') "
                "WITH CHECK (current_setting('app.bypass_rls', true) = 'on')"
            ),
        ])
    statements.append('DROP FUNCTION IF EXISTS grc_org_admin_can_read_mfa(bigint)')
    return statements


def apply_rls(apps=None, schema_editor=None, connection=None, dry_run=False):
    """Install (or re-install) RLS policies. Safe to run repeatedly."""
    connection = connection or (
        schema_editor.connection if schema_editor is not None else default_connection
    )
    if connection.vendor != 'postgresql':
        return []
    statements = build_statements(connection)
    if dry_run:
        return statements
    with connection.cursor() as cursor:
        # The migration/command itself must be able to read every row while it
        # installs policies.
        cursor.execute("SELECT set_config('app.bypass_rls', 'on', false)")
        # A fresh database may create the guardian tables after core.0011;
        # defer validation of the helper function's body until it is called.
        cursor.execute('SET check_function_bodies = false')
        for statement in statements:
            cursor.execute(statement)
        cursor.execute('SET check_function_bodies = true')
    return statements


def remove_rls(apps=None, schema_editor=None, connection=None):
    """Disable the policies (used by the migration reverse operation)."""
    connection = connection or (
        schema_editor.connection if schema_editor is not None else default_connection
    )
    if connection.vendor != 'postgresql':
        return
    with connection.cursor() as cursor:
        columns = _columns(cursor)
        tables = _base_tables(cursor)
        for table in sorted(tables):
            if table in EXCLUDED_TABLES or not _expression(table, columns.get(table, set())):
                continue
            cursor.execute(f'DROP POLICY IF EXISTS {POLICY_NAME} ON "{table}"')
            cursor.execute(f'DROP POLICY IF EXISTS {OVERSIGHT_POLICY_NAME} ON "{table}"')
            cursor.execute(f'ALTER TABLE "{table}" NO FORCE ROW LEVEL SECURITY')
            cursor.execute(f'ALTER TABLE "{table}" DISABLE ROW LEVEL SECURITY')
        if 'core_auditlog' in tables:
            cursor.execute('DROP POLICY IF EXISTS grc_auditlog_insert ON "core_auditlog"')
            cursor.execute('DROP POLICY IF EXISTS grc_auditlog_super_read ON "core_auditlog"')
            cursor.execute('DROP POLICY IF EXISTS grc_auditlog_super_update ON "core_auditlog"')
            cursor.execute('ALTER TABLE "core_auditlog" NO FORCE ROW LEVEL SECURITY')
            cursor.execute('ALTER TABLE "core_auditlog" DISABLE ROW LEVEL SECURITY')
        cursor.execute('DROP FUNCTION IF EXISTS grc_can_access(text, bigint)')
        cursor.execute('DROP FUNCTION IF EXISTS grc_can_access_org(bigint)')
        cursor.execute('DROP FUNCTION IF EXISTS grc_org_admin_can_read_mfa(bigint)')
        cursor.execute('DROP FUNCTION IF EXISTS grc_org_mfa_status(bigint)')
        cursor.execute('DROP FUNCTION IF EXISTS grc_org_admin_delete_mfa(bigint, bigint)')
