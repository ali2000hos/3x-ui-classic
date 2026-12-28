package database

import (
	"path/filepath"
	"testing"
)

// A 2.9 database gets the columns added since with a value, not NULL, in the rows it has.
func TestAddedColumnsFillExistingRows(t *testing.T) {
	added := map[string][]string{
		"inbounds":        {"traffic_reset_day", "keep_client_usage", "exclude_from_sub", "sub_sort_index"},
		"client_traffics": {"reset_max", "reset_count", "reset_day", "reset_weekday", "traffic_reset", "traffic_reset_day", "last_sub_fetch"},
	}
	path := filepath.Join(t.TempDir(), "x.db")
	if err := InitDB(path); err != nil {
		t.Fatal(err)
	}
	for table, columns := range added {
		if err := GetDB().Exec("INSERT INTO " + table + " (id) VALUES (1)").Error; err != nil {
			t.Fatal(err)
		}
		for _, column := range columns {
			if err := GetDB().Exec("ALTER TABLE " + table + " DROP COLUMN " + column).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	CloseDB()
	if err := InitDB(path); err != nil {
		t.Fatal(err)
	}
	defer CloseDB()
	for table, columns := range added {
		for _, column := range columns {
			var nulls, rows int64
			GetDB().Table(table).Count(&rows)
			if err := GetDB().Table(table).Where(column + " IS NULL").Count(&nulls).Error; err != nil || nulls != 0 || rows == 0 {
				t.Error(table, column, nulls, rows, err)
			}
		}
	}
}
