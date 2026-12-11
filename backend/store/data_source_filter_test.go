package store_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bytebase/bytebase/backend/common/testcontainer"
	storepb "github.com/bytebase/bytebase/backend/generated-go/store"
	"github.com/bytebase/bytebase/backend/store"
)

// newDataSourceFilterFixture creates three instances. instance-a has a
// read-only data source on another host and port, so a filter can match one
// data source of several; instance-c's host is mixed case.
func newDataSourceFilterFixture(t *testing.T) (context.Context, *store.Store) {
	t.Helper()
	ctx := context.Background()
	db, s, _ := testcontainer.NewMetadataDB(t)
	_, err := db.ExecContext(ctx, `
		INSERT INTO workspace (resource_id) VALUES ('default');
		INSERT INTO project (resource_id, workspace, name) VALUES ('project-a', 'default', 'Project A');
	`)
	require.NoError(t, err)

	for id, dataSources := range map[string][]*storepb.DataSource{
		"instance-a": {
			{Id: "admin", Type: storepb.DataSourceType_ADMIN, Host: "db.example.com", Port: "5432"},
			{Id: "read-only", Type: storepb.DataSourceType_READ_ONLY, Host: "replica.example.com", Port: "5433"},
		},
		"instance-b": {
			{Id: "admin", Type: storepb.DataSourceType_ADMIN, Host: "127.0.0.1", Port: "54321"},
		},
		"instance-c": {
			{Id: "admin", Type: storepb.DataSourceType_ADMIN, Host: "Warehouse.Example.net", Port: "3306"},
		},
	} {
		_, err := s.CreateInstance(ctx, &store.InstanceMessage{
			ResourceID: id,
			Workspace:  "default",
			Metadata:   &storepb.Instance{Engine: storepb.Engine_POSTGRES, DataSources: dataSources},
		})
		require.NoError(t, err)
	}

	_, err = db.ExecContext(ctx, `
		INSERT INTO db (instance, name, project) VALUES
			('instance-a', 'orders', 'project-a'),
			('instance-a', 'billing', 'project-a'),
			('instance-b', 'orders', 'project-a'),
			('instance-c', 'Orders', 'project-a');
	`)
	require.NoError(t, err)
	return ctx, s
}

// TestListInstancesFilterByDataSourceHostAndPort runs the host and port
// filters against PostgreSQL. Before the parameter was cast to text, every
// `==` form failed with SQLSTATE 42P18.
func TestListInstancesFilterByDataSourceHostAndPort(t *testing.T) {
	t.Parallel()
	ctx, s := newDataSourceFilterFixture(t)

	list := func(filter string) []string {
		t.Helper()
		filterQ, err := store.GetListInstanceFilter(filter)
		require.NoError(t, err)
		instances, err := s.ListInstances(ctx, &store.FindInstanceMessage{Workspace: "default", FilterQ: filterQ})
		require.NoError(t, err, filter)
		got := []string{}
		for _, instance := range instances {
			got = append(got, instance.ResourceID)
		}
		return got
	}

	require.Equal(t, []string{"instance-a"}, list(`host == "db.example.com"`))
	require.Equal(t, []string{"instance-a"}, list(`host == "replica.example.com"`))
	require.Equal(t, []string{"instance-a"}, list(`port == "5433"`))
	require.Equal(t, []string{"instance-b"}, list(`port == "54321"`))
	require.Equal(t, []string{"instance-b"}, list(`host == "127.0.0.1" && port == "54321"`))

	require.Greater(t, len(list(``)), 0)
	require.Empty(t, list(`host == "missing.example.com"`))
	require.Greater(t, len(list(`host == "db.example.com"`)), 0)
	require.Empty(t, list(`host == "DB.EXAMPLE.COM"`))
	require.Greater(t, len(list(`port.contains("543")`)), 0)
	require.Empty(t, list(`port == "543"`))

	require.Equal(t, []string{"instance-a"}, list(`host.contains("example.com")`))
	require.Equal(t, []string{"instance-a", "instance-b"}, list(`port.contains("543")`))

	// contains keeps the case of the value.
	require.Equal(t, []string{"instance-a"}, list(`host.contains("example")`))
	require.Equal(t, []string{"instance-c"}, list(`host.contains("Example")`))
	require.Greater(t, len(list(`host.contains("example")`)), 0)
	require.Empty(t, list(`host.contains("EXAMPLE")`))
}

func TestListDatabasesFilterByDataSourceHostAndPort(t *testing.T) {
	t.Parallel()
	ctx, s := newDataSourceFilterFixture(t)

	list := func(filter string) []string {
		t.Helper()
		filterQ, err := store.GetListDatabaseFilter("default", filter)
		require.NoError(t, err)
		databases, err := s.ListDatabases(ctx, &store.FindDatabaseMessage{Workspace: "default", FilterQ: filterQ})
		require.NoError(t, err, filter)
		got := []string{}
		for _, database := range databases {
			got = append(got, database.InstanceID+"/"+database.DatabaseName)
		}
		return got
	}
	instanceA := []string{"instance-a/billing", "instance-a/orders"}

	require.Equal(t, instanceA, list(`host == "db.example.com"`))
	require.Equal(t, instanceA, list(`host == "replica.example.com"`))
	require.Equal(t, instanceA, list(`port == "5433"`))
	require.Equal(t, []string{"instance-b/orders"}, list(`port == "54321"`))
	require.Equal(t, []string{"instance-b/orders"}, list(`host == "127.0.0.1" && port == "54321"`))

	require.Greater(t, len(list(``)), 0)
	require.Empty(t, list(`host == "missing.example.com"`))
	require.Greater(t, len(list(`host == "db.example.com"`)), 0)
	require.Empty(t, list(`host == "DB.EXAMPLE.COM"`))
	require.Greater(t, len(list(`port.contains("543")`)), 0)
	require.Empty(t, list(`port == "543"`))

	require.Equal(t, instanceA, list(`host.contains("example.com")`))
	require.Equal(t, []string{"instance-a/billing", "instance-a/orders", "instance-b/orders"}, list(`port.contains("543")`))

	// contains keeps the case of host, while name still ignores case.
	require.Equal(t, instanceA, list(`host.contains("example")`))
	require.Equal(t, []string{"instance-c/Orders"}, list(`host.contains("Example")`))
	require.Greater(t, len(list(`host.contains("example")`)), 0)
	require.Empty(t, list(`host.contains("EXAMPLE")`))
	require.Len(t, list(`name.contains("ORDERS")`), 3)
	require.Equal(t, []string{"instance-a/orders"}, list(`name.contains("ORDERS") && host.contains("example")`))
}
