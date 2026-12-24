// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package postgresql provides a PostgreSQL physical storage backend for Warden.
// Forked from github.com/openbao/openbao/physical/postgresql to avoid
// depending on the OpenBao monorepo module.
package postgresql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v5"
	log "github.com/hashicorp/go-hclog"
	metrics "github.com/hashicorp/go-metrics/compat"
	"github.com/hashicorp/go-secure-stdlib/parseutil"
	"github.com/hashicorp/go-uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/openbao/openbao/sdk/v2/physical"

	wardenphysical "github.com/stephnangue/warden/physical"
)

const (

	// The lock TTL matches the default that Consul API uses, 15 seconds.
	// Used as part of SQL commands to set/extend lock expiry time relative to
	// database clock.
	PostgreSQLLockTTLSeconds = 15

	// The amount of time to wait between the lock renewals
	PostgreSQLLockRenewInterval = 5 * time.Second

	// PostgreSQLLockRetryInterval is the amount of time to wait
	// if a lock fails before trying again.
	PostgreSQLLockRetryInterval = time.Second

	// lockHoldLimit is how long the lock is counted as held after the last
	// renewal that worked. The time left until it expires is for the node to
	// stop being active, before another can take the lock.
	lockHoldLimit = PostgreSQLLockTTLSeconds * time.Second * 2 / 3

	// lockRenewTimeout bounds one attempt to renew the lock, so that a
	// connection that hangs leaves time for another attempt.
	lockRenewTimeout = 3 * time.Second

	// lockRenewRetryPause is the time between two attempts to renew the lock.
	lockRenewRetryPause = 500 * time.Millisecond
)

// Verify PostgreSQLBackend satisfies the correct interfaces
var (
	_ physical.Backend              = (*PostgreSQLBackend)(nil)
	_ physical.TransactionalBackend = (*PostgreSQLBackend)(nil)
)

// HA backend was implemented based on the DynamoDB backend pattern
// With distinction using central postgres clock, hereby avoiding
// possible issues with multiple clocks
var (
	_ physical.HABackend = (*PostgreSQLBackend)(nil)
	_ physical.Lock      = (*PostgreSQLLock)(nil)
)

// PostgreSQLBackend is a physical backend that stores data
// within a PostgreSQL database.
type PostgreSQLBackend struct {
	table           string
	tableConstraint string
	index           string
	client          *sql.DB

	putQuery             string
	getQuery             string
	deleteQuery          string
	listQuery            string
	listPageQuery        string
	listPageLimitedQuery string

	haTable                  string
	haTableConstraint        string
	haGetLockValueQuery      string
	haUpsertLockIdentityExec string
	haRenewLockIdentityExec  string
	haDeleteLockExec         string
	haCheckLockHeldQuery     string

	haEnabled     bool
	logger        log.Logger
	txnPermitPool *physical.PermitPool

	fenceLock sync.RWMutex
	fence     *PostgreSQLLock
}

// PostgreSQLLock implements a lock using an PostgreSQL client.
type PostgreSQLLock struct {
	backend    *PostgreSQLBackend
	value, key string
	identity   string
	lock       sync.Mutex

	// stopRenewing ends the renewals, nil until the lock is acquired
	stopRenewing context.CancelFunc

	// ttlSeconds is how long a lock is valid for
	ttlSeconds int

	// renewInterval is how much time to wait between lock renewals.  must be << ttl
	renewInterval time.Duration

	// retryInterval is how much time to wait between attempts to grab the lock
	retryInterval time.Duration
}

// quoteIdentifier quotes an identifier (table or column name) for safe use
// in SQL queries, replacing any double quotes with escaped double quotes.
func quoteIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// schemaNames are the names the backend uses in its schema, each quoted. A
// constraint's or an index's name is the schema's, like a table's, so they
// are derived from their table's: two backends whose tables share a schema
// would otherwise clash on them.
type schemaNames struct {
	table, tableConstraint, index string
	haTable, haTableConstraint    string
}

// resolveSchemaNames reads the tables' names from conf, table and ha_table,
// and derives the others. haTable, the key once read in place of ha_table by
// mistake, is still read when ha_table isn't set, with a warning: a config
// that relied on it keeps its HA table.
func resolveSchemaNames(conf map[string]string) (names schemaNames, warning string) {
	table, ok := conf["table"]
	if !ok {
		table = "warden_kv_store"
	}
	haTable, ok := conf["ha_table"]
	if !ok {
		if haTable, ok = conf["haTable"]; ok {
			warning = "the HA table is named by haTable, which is read for compatibility only; name it with ha_table"
		} else {
			haTable = "warden_ha_locks"
		}
	}
	return schemaNames{
		table:             quoteIdentifier(table),
		tableConstraint:   quoteIdentifier(table + "_pkey"),
		index:             quoteIdentifier(table + "_idx"),
		haTable:           quoteIdentifier(haTable),
		haTableConstraint: quoteIdentifier(haTable + "_pkey"),
	}, warning
}

// parseHAEnabled reads ha_enabled, off when it isn't set. A value that isn't a
// boolean is an error, not off: the nodes of a cluster would each start active.
func parseHAEnabled(conf map[string]string) (bool, error) {
	raw, ok := conf["ha_enabled"]
	if !ok || raw == "" {
		return false, nil
	}
	enabled, err := parseutil.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("failed to parse value for `ha_enabled`: %w", err)
	}
	return enabled, nil
}

// NewPostgreSQLBackend constructs a PostgreSQL backend using the given
// API client, server address, credentials, and database. With opts.Login set,
// each new connection signs in with what it returns, and the connection URL
// holds no password.
func NewPostgreSQLBackend(conf map[string]string, logger log.Logger, opts wardenphysical.Options) (physical.Backend, error) {
	// Get the PostgreSQL credentials to perform read/write operations.
	connURL := connectionURL(conf)

	names, warning := resolveSchemaNames(conf)
	if warning != "" {
		logger.Warn(warning)
	}
	quotedTable, quotedHaTable := names.table, names.haTable

	haEnabled, err := parseHAEnabled(conf)
	if err != nil {
		return nil, err
	}

	maxParStr, ok := conf["max_parallel"]
	var maxParInt int
	if ok {
		maxParInt, err = strconv.Atoi(maxParStr)
		if err != nil {
			return nil, fmt.Errorf("failed parsing max_parallel parameter: %w", err)
		}
		if logger.IsDebug() {
			logger.Debug("max_parallel set", "max_parallel", maxParInt)
		}
	} else {
		maxParInt = physical.DefaultParallelOperations
	}

	txnMaxParStr, ok := conf["transaction_max_parallel"]
	var txnMaxParInt int
	if ok {
		txnMaxParInt, err = strconv.Atoi(txnMaxParStr)
		if err != nil {
			return nil, fmt.Errorf("failed parsing transaction_max_parallel parameter: %w", err)
		}
		if logger.IsDebug() {
			logger.Debug("transaction_max_parallel set", "transaction_max_parallel", txnMaxParInt)
		}
	} else {
		txnMaxParInt = physical.DefaultParallelTransactions
	}

	maxIdleConnsStr, maxIdleConnsIsSet := conf["max_idle_connections"]
	var maxIdleConns int
	if maxIdleConnsIsSet {
		maxIdleConns, err = strconv.Atoi(maxIdleConnsStr)
		if err != nil {
			return nil, fmt.Errorf("failed parsing max_idle_connections parameter: %w", err)
		}
		if logger.IsDebug() {
			logger.Debug("max_idle_connections set", "max_idle_connections", maxIdleConnsStr)
		}
	}

	// Set maximum retries for DB connection liveness check on startup.
	maxRetriesStr, ok := conf["max_connect_retries"]
	var maxRetriesInt int
	if ok {
		maxRetriesInt, err = strconv.Atoi(maxRetriesStr)
		if err != nil {
			return nil, fmt.Errorf("failed parsing max_connect_retries parameter: %w", err)
		}
		if logger.IsDebug() {
			logger.Debug("max_connect_retries set", "max_connect_retries", maxRetriesInt)
		}
	} else {
		maxRetriesInt = 1
	}

	// Create PostgreSQL handle for the database.
	db, err := doRetryConnect(logger, connURL, opts.Login, uint(maxRetriesInt))
	if err != nil {
		return nil, fmt.Errorf("failed to connect to postgres: %w", err)
	}
	db.SetMaxOpenConns(maxParInt)

	if maxIdleConnsIsSet {
		db.SetMaxIdleConns(maxIdleConns)
	}

	// Ensure we're running on a supported version of PostgreSQL
	var supportedVersion bool
	supportedVersionQuery := "SELECT current_setting('server_version_num')::int >= 90500"
	if err := db.QueryRow(supportedVersionQuery).Scan(&supportedVersion); err != nil {
		return nil, fmt.Errorf("failed to check for supported PostgreSQL version: %w", err)
	}

	if !supportedVersion {
		return nil, errors.New("PostgreSQL version must be at least 9.5")
	}

	// Setup the backend.
	m := &PostgreSQLBackend{
		table:           quotedTable,
		tableConstraint: names.tableConstraint,
		index:           names.index,
		client:          db,
		putQuery: "INSERT INTO " + quotedTable + " VALUES($1, $2, $3, $4)" +
			" ON CONFLICT (path, key) DO " +
			" UPDATE SET (parent_path, path, key, value) = ($1, $2, $3, $4)",
		getQuery:    "SELECT value FROM " + quotedTable + " WHERE path = $1 AND key = $2",
		deleteQuery: "DELETE FROM " + quotedTable + " WHERE path = $1 AND key = $2",
		// In the list queries, $1=path $2=likePrefix(path) $3=after $4=limit
		listQuery: "SELECT key FROM " + quotedTable + " WHERE path = $1" +
			" UNION ALL SELECT DISTINCT substring(substr(path, length($1)+1) from '^.*?/') FROM " + quotedTable +
			" WHERE parent_path LIKE $2" +
			" ORDER BY key",
		listPageQuery: "SELECT key FROM " + quotedTable + " WHERE path = $1 AND key > $3" +
			" UNION ALL SELECT DISTINCT substring(substr(path, length($1)+1) from '^.*?/') FROM " + quotedTable +
			" WHERE parent_path LIKE $2 AND substring(substr(path, length($1)+1) from '^.*?/') > $3" +
			" ORDER BY key",
		listPageLimitedQuery: "SELECT key FROM " + quotedTable + " WHERE path = $1 AND key > $3" +
			" UNION ALL SELECT DISTINCT substring(substr(path, length($1)+1) from '^.*?/') FROM " + quotedTable +
			" WHERE parent_path LIKE $2 AND substring(substr(path, length($1)+1) from '^.*?/') > $3" +
			" ORDER BY key LIMIT $4",
		haTable:           quotedHaTable,
		haTableConstraint: names.haTableConstraint,
		haGetLockValueQuery:
		// only read non expired data
		" SELECT ha_value FROM " + quotedHaTable + " WHERE NOW() <= valid_until AND ha_key = $1 ",
		haUpsertLockIdentityExec:
		// $1=identity $2=ha_key $3=ha_value $4=TTL in seconds
		// update only steals an expired lock
		" INSERT INTO " + quotedHaTable + " as t (ha_identity, ha_key, ha_value, valid_until) VALUES ($1, $2, $3, NOW() + $4 * INTERVAL '1 seconds'  ) " +
			" ON CONFLICT (ha_key) DO " +
			" UPDATE SET (ha_identity, ha_key, ha_value, valid_until) = ($1, $2, $3, NOW() + $4 * INTERVAL '1 seconds') " +
			" WHERE (t.valid_until < NOW() AND t.ha_key = $2)",
		haRenewLockIdentityExec:
		// Same parameters as haUpsertLockIdentityExec; just for the renewal
		// flow instead of the lock creation flow.
		//
		// update only renews our lock; it will not steal it and will not
		// create it if it doesn't exist.
		" UPDATE " + quotedHaTable +
			" SET (ha_identity, ha_key, ha_value, valid_until) = ($1, $2, $3, NOW() + $4 * INTERVAL '1 seconds') " +
			" WHERE (ha_identity = $1 AND ha_key = $2)  ",
		haDeleteLockExec:
		// $1=ha_identity $2=ha_key
		" DELETE FROM " + quotedHaTable + " WHERE ha_identity=$1 AND ha_key=$2 ",
		haCheckLockHeldQuery:
		// $1=ha_identity $2=ha_key $3=ha_value
		" SELECT COUNT(*) FROM " + quotedHaTable + " WHERE " +
			" ha_identity=$1 AND ha_key=$2 AND ha_value=$3 AND valid_until > NOW()  ",
		logger:        logger,
		txnPermitPool: physical.NewPermitPool(txnMaxParInt),
		haEnabled:     haEnabled,

		// No initial fence, but if a fence is here, we'll validate it inside
		// write transactions.
		fence: nil,
	}

	// Determine if we should create tables.
	rawSkipCreateTable, ok := conf["skip_create_table"]
	if !ok {
		rawSkipCreateTable = "false"
	}
	skipCreateTable, err := parseutil.ParseBool(rawSkipCreateTable)
	if err != nil {
		return nil, fmt.Errorf("failed to parse value for `skip_create_table`: %w", err)
	}
	if !skipCreateTable {
		if err := m.createTables(); err != nil {
			return nil, fmt.Errorf("failed to create tables: %w", err)
		}
	}

	return m, nil
}

// connectionURLEnv overrides the config file's connection_url.
const connectionURLEnv = "WARDEN_PG_CONNECTION_URL"

// connectionURL first checks the WARDEN_PG_CONNECTION_URL environment variable
// for a connection URL. If not set, falls back to the config file's connection_url.
func connectionURL(conf map[string]string) string {
	connURL := conf["connection_url"]
	if envURL := os.Getenv(connectionURLEnv); envURL != "" {
		connURL = envURL
	}

	return connURL
}

func doRetryConnect(logger log.Logger, connURL string, login loginFunc, retries uint) (*sql.DB, error) {
	db, err := openDB(connURL, login)
	if err != nil {
		return nil, err
	}

	b := backoff.NewExponentialBackOff()
	b.MaxInterval = 5 * time.Second
	b.InitialInterval = 15 * time.Millisecond

	op := func() (none struct{}, err error) {
		if err := db.Ping(); err != nil {
			logger.Debug("database not ready", "err", err)
			return none, err
		}
		return none, nil
	}

	if _, err := backoff.Retry(context.Background(), op, backoff.WithBackOff(b), backoff.WithMaxTries(retries)); err != nil {
		return nil, errors.Join(fmt.Errorf("unable to verify connection: %w", err), db.Close())
	}

	return db, nil
}

// parentPathIndexedQuery reports whether the table $1, its quoted name, has a
// valid index whose first column is parent_path.
const parentPathIndexedQuery = `SELECT EXISTS (SELECT 1 FROM pg_index i` +
	` JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]` +
	` WHERE i.indrelid = $1::text::regclass AND i.indisvalid AND a.attname = 'parent_path')`

// createTablesLockKey is the advisory lock key under which nodes create the
// tables of the storage table named table, one node at a time.
func createTablesLockKey(table string) int64 {
	h := fnv.New64a()
	h.Write([]byte("warden/postgresql/create-tables/" + table))
	return int64(h.Sum64())
}

// createTables creates the tables the backend needs, those that are missing.
//
// Nodes started together on a new database create them at the same time, and
// PostgreSQL refuses all but one CREATE ... IF NOT EXISTS of a name, with an
// error that depends on the timing: a unique violation (23505), "relation
// already exists" (42P07) or "type already exists" (42710). So a node first
// takes an advisory lock held until its transaction ends: each node waits for
// the one before it to commit, and its IF NOT EXISTS then finds the tables.
// The transaction reads committed, so that its statements after the wait see
// what that node committed.
func (m *PostgreSQLBackend) createTables() error {
	txn, err := m.client.BeginTx(context.TODO(), &sql.TxOptions{
		Isolation: sql.LevelReadCommitted,
	})
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}

	defer txn.Rollback() //nolint:errcheck

	if _, err := txn.Exec(`SELECT pg_advisory_xact_lock($1)`, createTablesLockKey(m.table)); err != nil {
		return fmt.Errorf("failed to lock table creation: %w", err)
	}

	createTableQuery := "CREATE TABLE IF NOT EXISTS " + m.table + " (" +
		`parent_path TEXT COLLATE "C" NOT NULL,` +
		`  path        TEXT COLLATE "C",` +
		`  key         TEXT COLLATE "C",` +
		`  value       BYTEA,` +
		`  CONSTRAINT ` + m.tableConstraint + ` PRIMARY KEY (path, key)` +
		`);`
	if _, err := txn.Exec(createTableQuery); err != nil {
		if strings.Contains(err.Error(), "SQLSTATE 25006") {
			m.logger.Warn("Skipping table creation as database is marked read-only", "err", err)
			return nil
		}
		return fmt.Errorf("failed to execute create query: %w", err)
	}

	// The index is created only when the table has none on parent_path,
	// whatever its name. A table created before the names were derived from
	// it holds one as parent_path_idx, and a second would slow every write,
	// and hold writes while it builds. A table created by hand without one,
	// which the fixed name used to skip in silence, gets it.
	var indexed bool
	if err := txn.QueryRow(parentPathIndexedQuery, m.table).Scan(&indexed); err != nil {
		return fmt.Errorf("failed to look up the table's indexes: %w", err)
	}
	if !indexed {
		createIndexQuery := `CREATE INDEX IF NOT EXISTS ` + m.index + ` ON ` + m.table + ` (parent_path);`
		if _, err := txn.Exec(createIndexQuery); err != nil {
			return fmt.Errorf("failed to create index on table: %w", err)
		}
	}

	if m.haEnabled {
		createTableQuery := `CREATE TABLE IF NOT EXISTS ` + m.haTable + ` (` +
			`  ha_key      TEXT COLLATE "C" NOT NULL,` +
			`  ha_identity TEXT COLLATE "C" NOT NULL,` +
			`  ha_value    TEXT COLLATE "C",` +
			`  valid_until TIMESTAMP WITH TIME ZONE NOT NULL,` +
			`  CONSTRAINT ` + m.haTableConstraint + ` PRIMARY KEY (ha_key)` +
			`);`
		if _, err := txn.Exec(createTableQuery); err != nil {
			return fmt.Errorf("failed to create ha table: %w", err)
		}
	}

	if err := txn.Commit(); err != nil {
		return fmt.Errorf("failed to apply transaction: %w", err)
	}

	return nil
}

// splitKey is a helper to split a full path key into individual
// parts: parentPath, path, key
func (m *PostgreSQLBackend) splitKey(fullPath string) (string, string, string) {
	var parentPath string
	var path string

	pieces := strings.Split(fullPath, "/")
	depth := len(pieces)
	key := pieces[depth-1]

	switch depth {
	case 1:
		parentPath = ""
		path = "/"
	case 2:
		parentPath = "/"
		path = "/" + pieces[0] + "/"
	default:
		parentPath = "/" + strings.Join(pieces[:depth-2], "/") + "/"
		path = "/" + strings.Join(pieces[:depth-1], "/") + "/"
	}

	return parentPath, path, key
}

// Put is used to insert or update an entry.
func (m *PostgreSQLBackend) Put(ctx context.Context, entry *physical.Entry) error {
	defer metrics.MeasureSince([]string{"postgres", "put"}, time.Now())

	parentPath, path, key := m.splitKey(entry.Key)

	if err := m.validateFence(ctx); err != nil {
		return err
	}

	_, err := m.client.ExecContext(ctx, m.putQuery, parentPath, path, key, entry.Value)
	if err != nil {
		return err
	}
	return nil
}

// Get is used to fetch and entry.
func (m *PostgreSQLBackend) Get(ctx context.Context, fullPath string) (*physical.Entry, error) {
	defer metrics.MeasureSince([]string{"postgres", "get"}, time.Now())

	_, path, key := m.splitKey(fullPath)

	var result []byte
	err := m.client.QueryRowContext(ctx, m.getQuery, path, key).Scan(&result)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	ent := &physical.Entry{
		Key:   fullPath,
		Value: result,
	}
	return ent, nil
}

// Delete is used to permanently delete an entry
func (m *PostgreSQLBackend) Delete(ctx context.Context, fullPath string) error {
	defer metrics.MeasureSince([]string{"postgres", "delete"}, time.Now())

	_, path, key := m.splitKey(fullPath)

	if err := m.validateFence(ctx); err != nil {
		return err
	}

	_, err := m.client.ExecContext(ctx, m.deleteQuery, path, key)
	if err != nil {
		return err
	}
	return nil
}

// List is used to list all the keys under a given
// prefix, up to the next prefix.
func (m *PostgreSQLBackend) List(ctx context.Context, prefix string) ([]string, error) {
	defer metrics.MeasureSince([]string{"postgres", "list"}, time.Now())

	return m.list(ctx, m.client, prefix)
}

// ListPage is used to list all the keys under a given
// prefix, after the given key, up to the given key.
func (m *PostgreSQLBackend) ListPage(ctx context.Context, prefix string, after string, limit int) ([]string, error) {
	defer metrics.MeasureSince([]string{"postgres", "list-page"}, time.Now())

	return m.listPage(ctx, m.client, prefix, after, limit)
}

// Close closes the connections to the database.
func (m *PostgreSQLBackend) Close() error {
	return m.client.Close()
}

// querier runs a query on the database, or in a transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func (m *PostgreSQLBackend) list(ctx context.Context, q querier, prefix string) ([]string, error) {
	path := "/" + prefix
	return queryKeys(ctx, q, m.listQuery, path, likePrefix(path))
}

func (m *PostgreSQLBackend) listPage(ctx context.Context, q querier, prefix, after string, limit int) ([]string, error) {
	path := "/" + prefix
	if limit <= 0 {
		return queryKeys(ctx, q, m.listPageQuery, path, likePrefix(path), after)
	}
	return queryKeys(ctx, q, m.listPageLimitedQuery, path, likePrefix(path), after, limit)
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// likePrefix is the LIKE pattern of the strings that start with prefix, each
// of its characters taken literally.
func likePrefix(prefix string) string {
	return likeEscaper.Replace(prefix) + "%"
}

func queryKeys(ctx context.Context, q querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanKeys(rows)
}

// keyRows is the part of sql.Rows scanKeys reads.
type keyRows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
}

// scanKeys reads every key. Next also stops when the query fails partway, so
// the keys are complete only when Err is nil.
func scanKeys(rows keyRows) ([]string, error) {
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, fmt.Errorf("failed to scan rows: %w", err)
		}

		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read rows: %w", err)
	}

	return keys, nil
}

// LockWith is used for mutual exclusion based on the given key.
func (p *PostgreSQLBackend) LockWith(key, value string) (physical.Lock, error) {
	identity, err := uuid.GenerateUUID()
	if err != nil {
		return nil, err
	}
	return &PostgreSQLLock{
		backend:       p,
		key:           key,
		value:         value,
		identity:      identity,
		ttlSeconds:    PostgreSQLLockTTLSeconds,
		renewInterval: PostgreSQLLockRenewInterval,
		retryInterval: PostgreSQLLockRetryInterval,
	}, nil
}

func (p *PostgreSQLBackend) HAEnabled() bool {
	return p.haEnabled
}

func (p *PostgreSQLBackend) RegisterActiveNodeLock(l physical.Lock) error {
	lock, ok := l.(*PostgreSQLLock)
	if !ok {
		return fmt.Errorf("expected PostgreSQLLock; got %T", l)
	}

	p.fenceLock.Lock()
	defer p.fenceLock.Unlock()
	p.fence = lock

	return nil
}

func (p *PostgreSQLBackend) validateFence(ctx context.Context) error {
	p.fenceLock.RLock()
	defer p.fenceLock.RUnlock()

	if p.fence == nil {
		return nil
	}

	if physical.IsUnfencedWrite(ctx) {
		return nil
	}

	held, err := p.fence.IsActivelyHeld(ctx)
	if err != nil {
		return fmt.Errorf("%v: err from database: %w", physical.ErrFencedWriteFailed, err)
	}
	if !held {
		return fmt.Errorf("%v: lock changed ownership", physical.ErrFencedWriteFailed)
	}

	return nil
}

// Lock tries to acquire the lock by repeatedly trying to create a record in the
// PostgreSQL table. It will block until either the stop channel is closed or
// the lock could be acquired successfully. The returned channel will be closed
// once someone else has taken the lock, or once PostgreSQL could not be spoken
// to for so long that the lock may soon expire. Unlock doesn't close it.
func (l *PostgreSQLLock) Lock(stopCh <-chan struct{}) (<-chan struct{}, error) {
	l.lock.Lock()
	defer l.lock.Unlock()

	var (
		success = make(chan time.Time, 1)
		errors  = make(chan error)
		leader  = make(chan struct{})
	)
	// try to acquire the lock asynchronously
	go l.tryToLock(stopCh, success, errors)

	select {
	case held := <-success:
		// after acquiring it successfully, we must renew the lock periodically
		ctx, cancel := context.WithCancel(context.Background())
		l.stopRenewing = cancel
		go l.periodicallyRenewLock(ctx, held, leader)
	case err := <-errors:
		return nil, err
	case <-stopCh:
		return nil, nil
	}

	return leader, nil
}

// Unlock releases the lock by deleting the lock record from the
// PostgreSQL table.
func (l *PostgreSQLLock) Unlock() error {
	pg := l.backend

	if l.stopRenewing != nil {
		l.stopRenewing()
	}

	// Delete lock owned by me
	_, err := pg.client.Exec(pg.haDeleteLockExec, l.identity, l.key)
	return err
}

// Value checks whether or not the lock is held by any instance of PostgreSQLLock,
// including this one, and returns the current value.
func (l *PostgreSQLLock) Value() (bool, string, error) {
	pg := l.backend
	var result string
	err := pg.client.QueryRow(pg.haGetLockValueQuery, l.key).Scan(&result)

	switch err {
	case nil:
		return true, result, nil
	case sql.ErrNoRows:
		return false, "", nil
	default:
		return false, "", err
	}
}

// IsActivelyHeld returns whether this lock instance currently holds the lock.
func (l *PostgreSQLLock) IsActivelyHeld(ctx context.Context) (bool, error) {
	pg := l.backend

	var result int
	err := pg.client.QueryRowContext(ctx, pg.haCheckLockHeldQuery, l.identity, l.key, l.value).Scan(&result)

	switch err {
	case nil:
		return result == 1, nil
	case sql.ErrNoRows:
		return false, nil
	default:
		return false, err
	}
}

// tryToLock tries to create a new item in PostgreSQL every `retryInterval`.
// As long as the item cannot be created (because it already exists), it will
// be retried. If the operation fails due to an error, it is sent to the errors
// channel. When the lock could be acquired successfully, the success channel,
// which must have room for it, gets the time from which the lock is held.
func (l *PostgreSQLLock) tryToLock(stop <-chan struct{}, success chan<- time.Time, errors chan error) {
	ticker := time.NewTicker(l.retryInterval)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			start := time.Now()
			gotlock, err := l.writeItem(context.Background(), l.backend.haUpsertLockIdentityExec, lockHoldLimit)
			switch {
			case err != nil:
				errors <- err
				return
			case gotlock:
				success <- start
				return
			}
		}
	}
}

// periodicallyRenewLock renews the lock, held since held, until ctx ends. It
// closes lost once the lock is someone else's, or may soon be.
func (l *PostgreSQLLock) periodicallyRenewLock(ctx context.Context, held time.Time, lost chan<- struct{}) {
	for waitUntil(ctx, held.Add(l.renewInterval)) {
		var gotlock bool
		var err error
		held, gotlock, err = l.renew(ctx, held)
		if ctx.Err() != nil {
			return // released
		}
		if err != nil || !gotlock {
			close(lost)

			if err != nil {
				l.backend.logger.Error("lock renewal failed", "key", l.key, "err", err)
			}

			return
		}
	}
}

// renew renews the lock, last known to be held at held, and returns the time
// from which it is held anew. An attempt that fails says nothing of who has the
// lock, and nobody else can take it before it expires, so renew tries again
// until lockHoldLimit has passed since held. It returns false with no error when
// the lock is someone else's.
//
// The times are those at which a query is sent, on this node's clock. The
// database counts from later on, so the lock never expires sooner than counted
// here.
func (l *PostgreSQLLock) renew(ctx context.Context, held time.Time) (time.Time, bool, error) {
	ctx, cancel := context.WithDeadline(ctx, held.Add(lockHoldLimit))
	defer cancel()

	var failure error
	for {
		start := time.Now()
		gotlock, err := l.writeItem(ctx, l.backend.haRenewLockIdentityExec, lockRenewTimeout)
		if err == nil {
			if failure != nil && gotlock {
				l.backend.logger.Info("renewed the lock after failing", "key", l.key)
			}
			return start, gotlock, nil
		}
		switch {
		case ctx.Err() == nil:
			if failure == nil {
				l.backend.logger.Warn("could not renew the lock, trying again while it is still held", "key", l.key, "err", err)
			}
			failure = err
		case failure == nil:
			failure = err
		default:
			// The attempt was cut short, which doesn't say why the others failed.
		}
		if !waitUntil(ctx, time.Now().Add(lockRenewRetryPause)) {
			return held, false, failure
		}
	}
}

// waitUntil waits until t. It reports false, at once, when ctx ends before.
func waitUntil(ctx context.Context, t time.Time) bool {
	timer := time.NewTimer(time.Until(t))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

func (l *PostgreSQLLock) writeItem(ctx context.Context, query string, timeout time.Duration) (bool, error) {
	pg := l.backend

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	sqlResult, err := pg.client.ExecContext(ctx, query, l.identity, l.key, l.value, l.ttlSeconds)
	if err != nil {
		return false, err
	}
	if sqlResult == nil {
		return false, errors.New("empty SQL response received")
	}

	ar, err := sqlResult.RowsAffected()
	if err != nil {
		return false, err
	}
	return ar == 1, nil
}
