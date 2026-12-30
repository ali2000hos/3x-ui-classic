// Package database provides database initialization, migration, and management utilities
// for the 3x-ui panel using GORM with SQLite.
package database

import (
	"bytes"
	"errors"
	"io"
	"log"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/crypto"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var db *gorm.DB

const (
	defaultUsername = "admin"
	defaultPassword = "admin"
)

func initModels() error {
	models := []any{
		&model.User{},
		&model.Inbound{},
		&model.OutboundTraffics{},
		&model.Setting{},
		&model.InboundClientIps{},
		&xray.ClientTraffic{},
		&model.HistoryOfSeeders{},
		&model.CustomGeoResource{},
		&model.ClientExternalLink{},
		&model.ClientDeviceLimit{},
		&model.ClientDevice{},
		&model.AdminEvent{},
		&model.ClientUsagePeriod{},
		&model.ProtocolHour{},
		&model.InboundDay{},
		&model.AccountPolicy{}, &model.AccountMember{}, &model.AccountEvent{}, &model.ExitState{},
		&model.ClientChange{},
	}
	for _, model := range models {
		if err := db.AutoMigrate(model); err != nil {
			log.Printf("Error auto migrating model: %v", err)
			return err
		}
	}
	return nil
}

// firstCredentials are the login of a new database: XUI_INIT_USERNAME and
// XUI_INIT_PASSWORD when both are set, for installs that run no setup script.
func firstCredentials() (username, password string, err error) {
	username, password = os.Getenv("XUI_INIT_USERNAME"), os.Getenv("XUI_INIT_PASSWORD")
	switch {
	case username == "" && password == "":
		return defaultUsername, defaultPassword, nil
	case username == "" || password == "":
		// falling back to admin/admin would leave open what the admin meant to close
		return "", "", errors.New("set both XUI_INIT_USERNAME and XUI_INIT_PASSWORD, or neither")
	}
	return username, password, nil
}

// initUser creates a default admin user if the users table is empty.
func initUser() error {
	empty, err := isTableEmpty("users")
	if err != nil {
		log.Printf("Error checking if users table is empty: %v", err)
		return err
	}
	if empty {
		username, password, err := firstCredentials()
		if err != nil {
			return err
		}
		if username == defaultUsername && password == defaultPassword {
			log.Print("WARNING: creating the default administrator account. Change the username and password before exposing this panel. On a fresh database set XUI_INIT_USERNAME and XUI_INIT_PASSWORD.")
		}
		hashedPassword, err := crypto.HashPasswordAsBcrypt(password)

		if err != nil {
			log.Printf("Error hashing default password: %v", err)
			return err
		}

		user := &model.User{
			Username: username,
			Password: hashedPassword,
		}
		return db.Create(user).Error
	}
	return nil
}

// privateDialMark is written once, into a database this version creates.
const privateDialMark = "BlockPrivateDial"

// BlocksPrivateDial says whether the built-in Xray template may refuse private destinations
// when the core connects. A panel older than that rule may never have stored its template,
// and its users keep reaching what they reached.
func BlocksPrivateDial() bool {
	var count int64
	db.Model(&model.HistoryOfSeeders{}).Where("seeder_name = ?", privateDialMark).Count(&count)
	return count > 0
}

// runSeeders migrates user passwords to bcrypt and records seeder execution to prevent re-running.
func runSeeders(isUsersEmpty bool) error {
	empty, err := isTableEmpty("history_of_seeders")
	if err != nil {
		log.Printf("Error checking if users table is empty: %v", err)
		return err
	}

	if empty && isUsersEmpty {
		return db.Create([]model.HistoryOfSeeders{{SeederName: "UserPasswordHash"}, {SeederName: privateDialMark}}).Error
	} else {
		var seedersHistory []string
		db.Model(&model.HistoryOfSeeders{}).Pluck("seeder_name", &seedersHistory)

		if !slices.Contains(seedersHistory, "UserPasswordHash") && !isUsersEmpty {
			var users []model.User
			db.Find(&users)

			for _, user := range users {
				hashedPassword, err := crypto.HashPasswordAsBcrypt(user.Password)
				if err != nil {
					log.Printf("Error hashing password for user '%s': %v", user.Username, err)
					return err
				}
				db.Model(&user).Update("password", hashedPassword)
			}

			hashSeeder := &model.HistoryOfSeeders{
				SeederName: "UserPasswordHash",
			}
			return db.Create(hashSeeder).Error
		}
	}

	return nil
}

// isTableEmpty returns true if the named table contains zero rows.
func isTableEmpty(tableName string) (bool, error) {
	var count int64
	err := db.Table(tableName).Count(&count).Error
	return count == 0, err
}

// walWanted is the opt-in to a write-ahead log, where readers and the writer do
// not block each other. It is an environment variable because the transaction
// lock is chosen before the database is open.
func walWanted() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("XUI_DB_JOURNAL_MODE")), "WAL")
}

// dsn adds the connection options: a writer waits for its turn and a
// transaction takes the write lock when it starts (one that reads first and
// writes later fails at once instead of waiting).
func dsn(dbPath string) string {
	return dbPath + "?_busy_timeout=10000&_txlock=immediate"
}

// SetJournalMode makes InitDB choose the journal mode. Only the panel service sets
// it: the mode is stored in the file, and the command line tools, which do not see
// the service's environment, must leave it as it is.
var SetJournalMode bool

// applyJournalMode switches to WAL when XUI_DB_JOURNAL_MODE=WAL, and back to a
// single file otherwise. A filesystem that cannot switch keeps the mode it has,
// so the panel still starts.
func applyJournalMode() {
	journal := "DELETE"
	if walWanted() {
		journal = "WAL"
	}
	var mode string
	if err := db.Raw("PRAGMA journal_mode=" + journal).Scan(&mode).Error; err != nil || !strings.EqualFold(mode, journal) {
		log.Printf("could not set the database journal mode to %s (now %q): %v", journal, mode, err)
	}
}

// RemoveWAL deletes the write-ahead log beside a closed database file, so that it
// is not applied to another file put in its place.
func RemoveWAL(dbPath string) error {
	for _, file := range []string{dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// dbFile is where InitDB opened the database.
var dbFile string

// InitDB sets up the database connection, migrates models, and runs seeders.
func InitDB(dbPath string) error {
	dbFile = dbPath
	dir := path.Dir(dbPath)
	err := os.MkdirAll(dir, 0o750)
	if err != nil {
		return err
	}

	var gormLogger logger.Interface

	if config.IsDebug() {
		gormLogger = logger.Default
	} else {
		gormLogger = logger.Discard
	}

	c := &gorm.Config{
		Logger: gormLogger,
	}
	db, err = gorm.Open(sqlite.Open(dsn(dbPath)), c)
	if err != nil {
		return err
	}
	if SetJournalMode {
		applyJournalMode()
	}

	if err := initModels(); err != nil {
		return err
	}

	isUsersEmpty, err := isTableEmpty("users")
	if err != nil {
		return err
	}

	if err := initUser(); err != nil {
		return err
	}
	// the database holds every password and key; older installs created it world-readable
	for _, file := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Chmod(file, 0o600); err != nil && !os.IsNotExist(err) {
			log.Printf("could not restrict access to the database: %v", err)
		}
	}
	return runSeeders(isUsersEmpty)
}

// CloseDB closes the database connection if it exists.
func CloseDB() error {
	if db != nil {
		sqlDB, err := db.DB()
		if err != nil {
			return err
		}
		return sqlDB.Close()
	}
	return nil
}

// GetDB returns the global GORM database instance.
func GetDB() *gorm.DB {
	return db
}

func IsNotFound(err error) bool {
	return errors.Is(err, gorm.ErrRecordNotFound)
}

// IsSQLiteDB checks if the given file is a valid SQLite database by reading its signature.
func IsSQLiteDB(file io.ReaderAt) (bool, error) {
	signature := []byte("SQLite format 3\x00")
	buf := make([]byte, len(signature))
	_, err := file.ReadAt(buf, 0)
	if err != nil {
		return false, err
	}
	return bytes.Equal(buf, signature), nil
}

// Snapshot returns a consistent copy of the database, also while it is being written to.
func Snapshot() ([]byte, error) {
	dir, err := os.MkdirTemp(path.Dir(dbFile), "xui-db-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	copyPath := path.Join(dir, "x-ui.db")
	if err := db.Exec("VACUUM INTO ?", copyPath).Error; err != nil {
		return nil, err
	}
	return os.ReadFile(copyPath)
}

// Checkpoint moves the write-ahead log into the database file and empties it.
func Checkpoint() error {
	err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE);").Error
	if err != nil {
		return err
	}
	return nil
}

// ValidateSQLiteDB opens the provided sqlite DB path with a throw-away connection
// and runs a PRAGMA integrity_check to ensure the file is structurally sound.
// It does not mutate global state or run migrations.
func ValidateSQLiteDB(dbPath string) error {
	if _, err := os.Stat(dbPath); err != nil { // file must exist
		return err
	}
	gdb, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		return err
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		return err
	}
	defer sqlDB.Close()
	var res string
	if err := gdb.Raw("PRAGMA integrity_check;").Scan(&res).Error; err != nil {
		return err
	}
	if res != "ok" {
		return errors.New("sqlite integrity check failed: " + res)
	}
	return nil
}
