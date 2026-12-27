package webhooks

import (
	"context"
	"errors"
	"fmt"

	"go.laravel.com/db"

	"github.com/vesforge/webhooks/core"
	"github.com/vesforge/webhooks/store/mysql"
	"github.com/vesforge/webhooks/store/postgres"
)

// ErrUnsupportedDialect is returned when the configured database dialect
// is not supported by vesforge/webhooks (supported: postgres, mysql, mariadb).
var ErrUnsupportedDialect = errors.New("webhooks/laravel: unsupported database dialect")

func resolveDB(ctx context.Context, connection string) *db.DB {
	if connection != "" {
		return db.From(db.Connection(ctx, connection))
	}
	return db.From(ctx)
}

func safeResolveDB(ctx context.Context, connection string) (conn *db.DB) {
	defer func() {
		if recover() != nil {
			conn = nil
		}
	}()
	return resolveDB(ctx, connection)
}

// TxExtractor returns a core.TxExtractor that reads the active transaction from
// go.laravel.com/db contexts. When ctx carries no active transaction on the
// configured connection, it returns nil so the store falls back to its *sql.DB pool.
func TxExtractor(connection string) core.TxExtractor {
	return func(ctx context.Context) core.DBTX {
		if tx, ok := core.TxFromContext(ctx); ok {
			return tx
		}
		if !db.InTransaction(ctx) {
			return nil
		}
		conn := safeResolveDB(ctx, connection)
		if conn == nil || !conn.InTransaction() {
			return nil
		}
		return conn
	}
}

// StoresFromContext builds a dialect-matched core.Store from the go.laravel.com/db
// connection in ctx.
func StoresFromContext(ctx context.Context, cfg Config) (core.Store, error) {
	conn := resolveDB(ctx, cfg.Connection)
	extractor := TxExtractor(cfg.Connection)

	switch conn.Dialect() {
	case db.Postgres:
		opts := []postgres.Option{
			postgres.WithTxExtractor(extractor),
		}
		if cfg.Schema != "" {
			opts = append(opts, postgres.WithSchema(cfg.Schema))
		}
		if cfg.TablePrefix != "" {
			opts = append(opts, postgres.WithTablePrefix(cfg.TablePrefix))
		}
		st, err := postgres.New(conn.Pool(), opts...)
		if err != nil {
			return nil, err
		}
		return st, nil

	case db.MySQL, db.MariaDB:
		opts := []mysql.Option{
			mysql.WithTxExtractor(extractor),
		}
		if cfg.TablePrefix != "" {
			opts = append(opts, mysql.WithTablePrefix(cfg.TablePrefix))
		}
		st, err := mysql.New(conn.Pool(), opts...)
		if err != nil {
			return nil, err
		}
		return st, nil

	default:
		return nil, fmt.Errorf("%w: %v", ErrUnsupportedDialect, conn.Dialect())
	}
}

func migrateFromContext(ctx context.Context, cfg Config) error {
	conn := resolveDB(ctx, cfg.Connection)
	switch conn.Dialect() {
	case db.Postgres:
		var opts []postgres.Option
		if cfg.Schema != "" {
			opts = append(opts, postgres.WithSchema(cfg.Schema))
		}
		if cfg.TablePrefix != "" {
			opts = append(opts, postgres.WithTablePrefix(cfg.TablePrefix))
		}
		st, err := postgres.New(conn.Pool(), opts...)
		if err != nil {
			return err
		}
		return st.Migrate(ctx)

	case db.MySQL, db.MariaDB:
		var opts []mysql.Option
		if cfg.TablePrefix != "" {
			opts = append(opts, mysql.WithTablePrefix(cfg.TablePrefix))
		}
		st, err := mysql.New(conn.Pool(), opts...)
		if err != nil {
			return err
		}
		return st.Migrate(ctx)

	default:
		return fmt.Errorf("%w: %v", ErrUnsupportedDialect, conn.Dialect())
	}
}
