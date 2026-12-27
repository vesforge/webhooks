// Package migrations embeds SQL DDL files for PostgreSQL and MySQL/MariaDB.
package migrations

import "embed"

// PostgresFS contains embedded PostgreSQL schema migrations.
//
//go:embed postgres/*.sql
var PostgresFS embed.FS

// MySQLFS contains embedded MySQL schema migrations.
//
//go:embed mysql/*.sql
var MySQLFS embed.FS
