//! Normalize legacy whole-second SQLite timestamps to upstream `SeaORM` 2.0.4's `.0` text format.
//!
//! Upstream `sea-orm` 2.0.4 (`with-time`) binds whole-second `PrimitiveDateTime` values in SQLite
//! as `"YYYY-MM-DD HH:MM:SS.0"` and trims trailing fractional zeros. Rows written before
//! reverting the local `SeaORM` patch used `"YYYY-MM-DD HH:MM:SS"` (without `.0`) or fixed-width
//! trailing zeros. This migration normalizes all `PrimitiveDateTime` columns idempotently on
//! SQLite only (no-op on PostgreSQL and MySQL) so lexicographical comparisons and covering indexes
//! remain consistent.

use super::runner::prelude::*;
use sea_orm::{
    DbBackend,
    sea_query::{BinOper, Func, IntoTableRef, LikeExpr},
};

use crate::entities::{
    api_key, api_key_hook_permission, api_key_ssh_target_permission, audit_log, execution, hook,
    hook_parameter, ssh_credential, ssh_target,
};

pub struct Migration;

migration_name!(Migration);

async fn normalize_column<T, C>(manager: &SchemaManager<'_>, table: T, col: C) -> Result<(), DbErr>
where
    T: IntoTableRef + Copy + Send,
    C: IntoIden + Copy + Send,
{
    // 1. Append `.0` to legacy 19-char whole-second timestamps without a decimal point.
    let add_dot_zero = Query::update()
        .table(table)
        .value(
            col,
            Expr::col(col).binary(BinOper::Custom("||"), Expr::val(".0")),
        )
        .and_where(Expr::col(col).is_not_null())
        .and_where(Expr::expr(Func::char_length(Expr::col(col))).eq(19))
        .and_where(Expr::col(col).like(LikeExpr::new("____-__-__ __:__:__")))
        .and_where(Expr::col(col).not_like(LikeExpr::new("%.%")))
        .to_owned();
    manager.execute(add_dot_zero).await?;

    // 2. Strip trailing fractional zeros to match upstream `SeaORM` 2.0.4 SQLite formatting
    //    (e.g. `.100` -> `.1`, `.123400` -> `.1234`, `.000` -> `.`).
    let trim_zeros = Query::update()
        .table(table)
        .value(
            col,
            Func::cust("RTRIM").args([Expr::col(col), Expr::val("0")]),
        )
        .and_where(Expr::col(col).is_not_null())
        .and_where(Expr::col(col).like(LikeExpr::new("____-__-__ __:__:__.%0")))
        .and_where(Expr::col(col).not_like(LikeExpr::new("____-__-__ __:__:__.0")))
        .to_owned();
    manager.execute(trim_zeros).await?;

    // 3. Ensure `.0` remains if step 2 trimmed an all-zero fraction (`.000` -> `.` -> `.0`).
    let restore_dot_zero = Query::update()
        .table(table)
        .value(
            col,
            Expr::col(col).binary(BinOper::Custom("||"), Expr::val("0")),
        )
        .and_where(Expr::col(col).is_not_null())
        .and_where(Expr::col(col).like(LikeExpr::new("____-__-__ __:__:__.")))
        .to_owned();
    manager.execute(restore_dot_zero).await
}

async fn normalize_all_sqlite_timestamps(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    if manager.get_database_backend() != DbBackend::Sqlite {
        return Ok(());
    }

    normalize_column(manager, api_key::Entity, api_key::Column::CreatedAt).await?;
    normalize_column(manager, api_key::Entity, api_key::Column::UpdatedAt).await?;
    normalize_column(
        manager,
        api_key_hook_permission::Entity,
        api_key_hook_permission::Column::CreatedAt,
    )
    .await?;
    normalize_column(
        manager,
        api_key_ssh_target_permission::Entity,
        api_key_ssh_target_permission::Column::CreatedAt,
    )
    .await?;
    normalize_column(manager, audit_log::Entity, audit_log::Column::Timestamp).await?;
    normalize_column(manager, execution::Entity, execution::Column::Timestamp).await?;
    normalize_column(manager, hook::Entity, hook::Column::DeletedAt).await?;
    normalize_column(manager, hook::Entity, hook::Column::CreatedAt).await?;
    normalize_column(manager, hook::Entity, hook::Column::UpdatedAt).await?;
    normalize_column(
        manager,
        hook_parameter::Entity,
        hook_parameter::Column::CreatedAt,
    )
    .await?;
    normalize_column(
        manager,
        ssh_credential::Entity,
        ssh_credential::Column::CreatedAt,
    )
    .await?;
    normalize_column(
        manager,
        ssh_credential::Entity,
        ssh_credential::Column::UpdatedAt,
    )
    .await?;
    normalize_column(manager, ssh_target::Entity, ssh_target::Column::CreatedAt).await?;
    normalize_column(manager, ssh_target::Entity, ssh_target::Column::UpdatedAt).await?;

    Ok(())
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager<'_>) -> Result<(), DbErr> {
        normalize_all_sqlite_timestamps(manager).await
    }

    async fn down(&self, _manager: &SchemaManager<'_>) -> Result<(), DbErr> {
        // Intentional no-op: upstream SeaORM 2.0.4 (`with-time`) binds whole-second SQLite
        // timestamps with a trailing `.0`, so reverting would break lexicographical comparisons
        // against newly written rows.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::{Migrator, MigratorTrait};
    use sea_orm::{
        ActiveModelTrait, ActiveValue::Set, ConnectionTrait, Database, sea_query::Query,
    };
    use uuid::Uuid;

    async fn insert_hook_raw(
        db: &sea_orm::DatabaseConnection,
        id: Uuid,
        name: &str,
        created_at: &str,
        updated_at: &str,
        deleted_at: Option<&str>,
    ) {
        let stmt = Query::insert()
            .into_table(hook::Entity)
            .columns([
                hook::Column::Id,
                hook::Column::Name,
                hook::Column::ScriptPath,
                hook::Column::DefaultTimeoutSeconds,
                hook::Column::IsDeleted,
                hook::Column::DeletedAt,
                hook::Column::CreatedAt,
                hook::Column::UpdatedAt,
                hook::Column::AuthMode,
                hook::Column::ExecutionType,
                hook::Column::IsActive,
                hook::Column::StdoutLogMode,
            ])
            .values_panic([
                id.into(),
                name.into(),
                "/usr/local/bin/demo.sh".into(),
                30.into(),
                deleted_at.is_some().into(),
                deleted_at.into(),
                created_at.into(),
                updated_at.into(),
                "CANONICAL_V1".into(),
                "LOCAL".into(),
                true.into(),
                "full".into(),
            ])
            .to_owned();
        db.execute(&stmt)
            .await
            .expect("insert raw hook timestamp fixture");
    }

    async fn fetch_hook_timestamps(
        db: &sea_orm::DatabaseConnection,
        id: Uuid,
    ) -> (String, String, Option<String>) {
        let stmt = Query::select()
            .columns([
                hook::Column::CreatedAt,
                hook::Column::UpdatedAt,
                hook::Column::DeletedAt,
            ])
            .from(hook::Entity)
            .and_where(Expr::col(hook::Column::Id).eq(id))
            .to_owned();
        let row = db
            .query_one(&stmt)
            .await
            .expect("query hook row")
            .expect("hook row exists");
        (
            row.try_get_by_index::<String>(0).expect("created_at"),
            row.try_get_by_index::<String>(1).expect("updated_at"),
            row.try_get_by_index::<Option<String>>(2)
                .expect("deleted_at"),
        )
    }

    #[tokio::test]
    async fn upstream_seaorm_binds_whole_second_with_dot_zero_and_trims_zeros() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("connect sqlite memory db");
        Migrator::up(&db, None).await.expect("run migrations");

        let whole_dt = time::PrimitiveDateTime::new(
            time::Date::from_calendar_date(2026, time::Month::November, 22).expect("valid date"),
            time::Time::from_hms(1, 2, 3).expect("valid time"),
        );
        let frac_dt = time::PrimitiveDateTime::new(
            time::Date::from_calendar_date(2026, time::Month::November, 22).expect("valid date"),
            time::Time::from_hms_milli(1, 2, 3, 100).expect("valid time"),
        );
        let seaorm_id = Uuid::new_v4();
        hook::ActiveModel {
            id: Set(seaorm_id),
            name: Set("seaorm-binding-probe".to_owned()),
            description: Set(None),
            script_path: Set("/usr/local/bin/demo.sh".to_owned()),
            default_timeout_seconds: Set(30),
            run_as_user: Set(None),
            owner_key_id: Set(None),
            is_deleted: Set(false),
            deleted_at: Set(None),
            deleted_by: Set(None),
            created_at: Set(whole_dt),
            updated_at: Set(frac_dt),
            auth_mode: Set(hook::AuthMode::CanonicalV1),
            hmac_secret: Set(None),
            signature_header: Set(None),
            signature_prefix: Set(None),
            canonical_template: Set(None),
            sample_payload_json: Set(None),
            args_template: Set(None),
            execution_type: Set(hook::HookExecutionType::Local),
            ssh_target_id: Set(None),
            is_active: Set(true),
            disabled_reason: Set(None),
            stdout_log_mode: Set(hook::StdoutLogMode::Full),
        }
        .insert(&db)
        .await
        .expect("insert seaorm hook");
        let (bound_created, bound_updated, bound_deleted) =
            fetch_hook_timestamps(&db, seaorm_id).await;
        assert_eq!(bound_created, "2026-11-22 01:02:03.0");
        assert_eq!(bound_updated, "2026-11-22 01:02:03.1");
        assert_eq!(bound_deleted, None);
    }

    #[tokio::test]
    async fn normalizes_sqlite_timestamps_idempotently_and_preserves_nulls() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("connect sqlite memory db");
        Migrator::up(&db, None).await.expect("run migrations");

        // Insert legacy timestamp shapes (19-char whole-second, trailing zeros, all-zero frac, NULL).
        let id_whole = Uuid::new_v4();
        let id_frac = Uuid::new_v4();
        let id_zeros = Uuid::new_v4();
        insert_hook_raw(
            &db,
            id_whole,
            "legacy-whole",
            "2026-11-22 01:02:03",
            "2026-11-22 01:02:03.0",
            None,
        )
        .await;
        insert_hook_raw(
            &db,
            id_frac,
            "legacy-frac",
            "2026-11-22 01:02:03.100",
            "2026-11-22 01:02:03.123400",
            Some("2026-11-22 01:02:04"),
        )
        .await;
        insert_hook_raw(
            &db,
            id_zeros,
            "legacy-all-zeros",
            "2026-11-22 01:02:03.000",
            "2026-11-22 01:02:03.000000",
            Some("2026-11-22 01:02:04.500"),
        )
        .await;

        let manager = SchemaManager::new(&db);
        // Run twice to prove strict idempotency.
        Migration.up(&manager).await.expect("first normalize");
        Migration.up(&manager).await.expect("second normalize");

        assert_eq!(
            fetch_hook_timestamps(&db, id_whole).await,
            (
                "2026-11-22 01:02:03.0".to_owned(),
                "2026-11-22 01:02:03.0".to_owned(),
                None,
            )
        );
        assert_eq!(
            fetch_hook_timestamps(&db, id_frac).await,
            (
                "2026-11-22 01:02:03.1".to_owned(),
                "2026-11-22 01:02:03.1234".to_owned(),
                Some("2026-11-22 01:02:04.0".to_owned()),
            )
        );
        assert_eq!(
            fetch_hook_timestamps(&db, id_zeros).await,
            (
                "2026-11-22 01:02:03.0".to_owned(),
                "2026-11-22 01:02:03.0".to_owned(),
                Some("2026-11-22 01:02:04.5".to_owned()),
            )
        );
    }
}
