//! Adds `hooks.stdout_log_mode`: hook-level policy controlling whether captured `stdout` is
//! persisted in execution history and returned to the invoking caller.
//!
//! Stored as a plain `TEXT` column with default `'full'` (never a native database enum) so the
//! schema stays portable across SQLite, PostgreSQL, and MySQL without vendor-specific DDL.
//! Existing hooks keep their pre-existing `'full'` behavior.

use super::runner::prelude::*;

#[derive(DeriveIden)]
enum Hooks {
    Table,
    StdoutLogMode,
}

pub struct Migration;

migration_name!(Migration);

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager<'_>) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Hooks::Table)
                    .add_column(
                        ColumnDef::new(Hooks::StdoutLogMode)
                            .text()
                            .not_null()
                            .default("full"),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager<'_>) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Hooks::Table)
                    .drop_column(Hooks::StdoutLogMode)
                    .to_owned(),
            )
            .await
    }
}
