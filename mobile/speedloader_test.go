//go:build mobile
// +build mobile

package lndmobile

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/lightningnetwork/lnd/sqldb"
	"github.com/stretchr/testify/require"
)

// TestNewPermissionsManager verifies that NewPermissionsManager succeeds with
// all subservers registered in the mobile build and populates key URIs,
// including Zeus's custom WalletKit.Rescan RPC.
func TestNewPermissionsManager(t *testing.T) {
	pm, err := NewPermissionsManager()
	require.NoError(t, err)

	for _, uri := range []string{
		"/lnrpc.Lightning/GetInfo",
		"/lnrpc.WalletUnlocker/UnlockWallet",
		"/walletrpc.WalletKit/Rescan",
		"/routerrpc.Router/SendPaymentV2",
		"/invoicesrpc.Invoices/AddHoldInvoice",
	} {
		_, ok := pm.URIPermissions(uri)
		require.True(t, ok, "missing permissions for %s", uri)
	}
}

// TestPopulatePreferredGraphLookups verifies that populatePreferredGraphLookups
// populates graph_preferred_nodes and graph_preferred_channels after rows are
// bulk-inserted into graph_nodes and graph_channels (mirroring what
// graphmig.MigrateGraphToSQL does during Express Graph Sync).
func TestPopulatePreferredGraphLookups(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "lnd.sqlite")

	store, err := sqldb.NewSqliteStore(
		&sqldb.SqliteConfig{
			BusyTimeout:   sqldb.DefaultSqliteBusyTimeout,
			PragmaOptions: []string{"synchronous=off"},
		},
		dbPath,
	)
	require.NoError(t, err)
	defer store.Close()

	err = store.ApplyAllMigrations(ctx, sqldb.GetMigrations())
	require.NoError(t, err)

	tx, err := store.GetBaseDB().DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer tx.Rollback()

	pub1 := make([]byte, 33)
	pub1[0] = 0x02
	pub1[32] = 0x01
	pub2 := make([]byte, 33)
	pub2[0] = 0x03
	pub2[32] = 0x02

	res, err := tx.ExecContext(ctx, `
		INSERT INTO graph_nodes (version, pub_key, alias, last_update, signature)
		VALUES (1, ?, 'node1', 1000, X'deadbeef')
	`, pub1)
	require.NoError(t, err)
	node1ID, err := res.LastInsertId()
	require.NoError(t, err)

	res, err = tx.ExecContext(ctx, `
		INSERT INTO graph_nodes (version, pub_key, alias, last_update, signature)
		VALUES (1, ?, 'node2', 1000, X'cafebabe')
	`, pub2)
	require.NoError(t, err)
	node2ID, err := res.LastInsertId()
	require.NoError(t, err)

	scid := []byte{0, 0, 0, 0, 0, 1, 0, 1}
	res, err = tx.ExecContext(ctx, `
		INSERT INTO graph_channels (
			version, scid, node_id_1, node_id_2, outpoint, capacity
		) VALUES (1, ?, ?, ?, '0000:0', 1000000)
	`, scid, node1ID, node2ID)
	require.NoError(t, err)
	chanID, err := res.LastInsertId()
	require.NoError(t, err)

	err = populatePreferredGraphLookups(ctx, tx)
	require.NoError(t, err)

	// Verify idempotency by running a second time.
	err = populatePreferredGraphLookups(ctx, tx)
	require.NoError(t, err)

	require.NoError(t, tx.Commit())

	var gotNodeCount, gotChanCount int
	err = store.GetBaseDB().DB.QueryRowContext(
		ctx, `SELECT COUNT(*) FROM graph_preferred_nodes`,
	).Scan(&gotNodeCount)
	require.NoError(t, err)
	require.Equal(t, 2, gotNodeCount)

	var gotChanID int64
	err = store.GetBaseDB().DB.QueryRowContext(
		ctx, `SELECT COUNT(*), MAX(channel_id) FROM graph_preferred_channels`,
	).Scan(&gotChanCount, &gotChanID)
	require.NoError(t, err)
	require.Equal(t, 1, gotChanCount)
	require.Equal(t, chanID, gotChanID)
}
