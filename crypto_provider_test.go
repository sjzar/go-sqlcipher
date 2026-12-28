// Copyright (C) 2026 The go-sqlcipher authors.
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file.

//go:build cgo

package sqlite3_test

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	sqlite3 "github.com/sjzar/go-sqlcipher"
	"github.com/stretchr/testify/require"
)

func expectedCipherProvider() string {
	switch runtime.GOOS {
	case "darwin":
		return "commoncrypto"
	case "windows":
		return "cng"
	default:
		return "libtomcrypt"
	}
}

func TestCipherProviderPlatform(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "provider.db")
	dsn := dbPath + "?_pragma_key=passphrase&_pragma_cipher_page_size=4096"
	db, err := sql.Open("sqlcipher", dsn)
	require.NoError(t, err)
	defer db.Close()

	var provider string
	err = db.QueryRow("PRAGMA cipher_provider;").Scan(&provider)
	require.NoError(t, err)
	require.Equal(t, expectedCipherProvider(), provider)

	var version string
	err = db.QueryRow("PRAGMA cipher_provider_version;").Scan(&version)
	require.NoError(t, err)
	require.NotEmpty(t, version)

	var cipher string
	err = db.QueryRow("PRAGMA cipher;").Scan(&cipher)
	require.NoError(t, err)
	require.Equal(t, "aes-256-cbc", cipher)
}

func TestCipherProviderSQLCipher4ReadWriteAndRekey(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rw_multipage.db")
	rawKey := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	dsn := dbPath + fmt.Sprintf("?_pragma_key=x'%s'&_pragma_cipher_page_size=4096", rawKey)

	db, err := sql.Open("sqlcipher", dsn)
	require.NoError(t, err)

	_, err = db.Exec(`CREATE TABLE blobs (id INTEGER PRIMARY KEY, payload BLOB NOT NULL, digest TEXT NOT NULL);`)
	require.NoError(t, err)

	tx, err := db.Begin()
	require.NoError(t, err)
	stmt, err := tx.Prepare(`INSERT INTO blobs (id, payload, digest) VALUES (?, ?, ?)`)
	require.NoError(t, err)

	const numRows = 64
	expectedDigests := make([]string, numRows)
	for i := 0; i < numRows; i++ {
		buf := make([]byte, 3500)
		for j := range buf {
			buf[j] = byte((i*31 + j*17) & 0xff)
		}
		sum := sha256.Sum256(buf)
		expectedDigests[i] = hex.EncodeToString(sum[:])
		_, err = stmt.Exec(i+1, buf, expectedDigests[i])
		require.NoError(t, err)
	}
	require.NoError(t, stmt.Close())
	require.NoError(t, tx.Commit())
	require.NoError(t, db.Close())

	encrypted, err := sqlite3.IsEncrypted(dbPath)
	require.NoError(t, err)
	require.True(t, encrypted)

	// Re-open and verify every page's HMAC and plaintext integrity.
	db, err = sql.Open("sqlcipher", dsn)
	require.NoError(t, err)
	rows, err := db.Query(`SELECT id, payload, digest FROM blobs ORDER BY id`)
	require.NoError(t, err)
	count := 0
	for rows.Next() {
		var id int
		var payload []byte
		var digest string
		require.NoError(t, rows.Scan(&id, &payload, &digest))
		sum := sha256.Sum256(payload)
		require.Equal(t, expectedDigests[id-1], digest)
		require.Equal(t, digest, hex.EncodeToString(sum[:]))
		count++
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	require.Equal(t, numRows, count)

	// Exercise REKEY (exercises provider key change on the same codec context).
	newKey := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	_, err = db.Exec(fmt.Sprintf("PRAGMA rekey = \"x'%s'\";", newKey))
	require.NoError(t, err)
	require.NoError(t, db.Close())

	// Old key must fail.
	oldDB, err := sql.Open("sqlcipher", dsn)
	require.NoError(t, err)
	var dummy int
	err = oldDB.QueryRow(`SELECT count(*) FROM blobs`).Scan(&dummy)
	require.Error(t, err)
	_ = oldDB.Close()

	// New key must succeed and preserve all data.
	newDSN := dbPath + fmt.Sprintf("?_pragma_key=x'%s'&_pragma_cipher_page_size=4096", newKey)
	newDB, err := sql.Open("sqlcipher", newDSN)
	require.NoError(t, err)
	defer newDB.Close()

	var integrity string
	require.NoError(t, newDB.QueryRow(`PRAGMA integrity_check;`).Scan(&integrity))
	require.Equal(t, "ok", integrity)
	require.NoError(t, newDB.QueryRow(`SELECT count(*) FROM blobs`).Scan(&count))
	require.Equal(t, numRows, count)
}

type providerSimpleTokenizer struct{}

func (providerSimpleTokenizer) Tokenize(text []byte, _ int, emit sqlite3.FTS5TokenEmitter) error {
	start := -1
	for i := 0; i <= len(text); i++ {
		if i < len(text) && text[i] != ' ' {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			tok := strings.ToLower(string(text[start:i]))
			if err := emit([]byte(tok), start, i, false); err != nil {
				return err
			}
			start = -1
		}
	}
	return nil
}

func TestCipherProviderEncryptedFTS5AndTokenizer(t *testing.T) {
	driverName := "sqlcipher_provider_fts5_test"
	sql.Register(driverName, &sqlite3.SQLiteDriver{
		ConnectHook: func(c *sqlite3.SQLiteConn) error {
			return c.RegisterFTS5Tokenizer("provider_ws", func([]string) (sqlite3.FTS5Tokenizer, error) {
				return providerSimpleTokenizer{}, nil
			})
		},
	})

	dbPath := filepath.Join(t.TempDir(), "fts5_encrypted.db")
	dsn := dbPath + "?_pragma_key=fts5-passphrase&_pragma_cipher_page_size=4096"
	db, err := sql.Open(driverName, dsn)
	require.NoError(t, err)
	defer db.Close()

	_, err = db.Exec(`CREATE VIRTUAL TABLE notes USING fts5(body, tokenize = 'provider_ws');`)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO notes(body) VALUES ('Hardware Crypto AES'), ('SQLCipher CommonCrypto CNG');`)
	require.NoError(t, err)

	var n int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM notes WHERE notes MATCH 'crypto'`).Scan(&n))
	require.Equal(t, 1, n)
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM notes WHERE notes MATCH 'cng'`).Scan(&n))
	require.Equal(t, 1, n)

	encrypted, err := sqlite3.IsEncrypted(dbPath)
	require.NoError(t, err)
	require.True(t, encrypted)
}

func TestCipherProviderCrossProviderLibTomCryptFixture(t *testing.T) {
	// 1. Existing SQLCipher 4 fixture created with LibTomCrypt.
	t.Run("sqlcipher4.sqlite3", func(t *testing.T) {
		dbname := filepath.Join("testdata", "sqlcipher4.sqlite3")
		encrypted, err := sqlite3.IsEncrypted(dbname)
		require.NoError(t, err)
		require.True(t, encrypted)

		db, err := sql.Open("sqlcipher", dbname+"?_pragma_key=passphrase&_pragma_cipher_page_size=4096")
		require.NoError(t, err)
		defer db.Close()

		var integrity string
		require.NoError(t, db.QueryRow("PRAGMA integrity_check;").Scan(&integrity))
		require.Equal(t, "ok", integrity)

		var n int
		require.NoError(t, db.QueryRow("SELECT count(*) FROM sqlite_master;").Scan(&n))
		require.True(t, n >= 0)
	})

	// 2. Multi-page LibTomCrypt-generated SQLCipher 4 fixture with deterministic SHA-256 payloads.
	t.Run("sqlcipher4_ltc.sqlite3", func(t *testing.T) {
		dbname := filepath.Join("testdata", "sqlcipher4_ltc.sqlite3")
		if _, err := os.Stat(dbname); err != nil {
			t.Fatalf("missing LibTomCrypt interop fixture %s: %v", dbname, err)
		}
		encrypted, err := sqlite3.IsEncrypted(dbname)
		require.NoError(t, err)
		require.True(t, encrypted)

		db, err := sql.Open("sqlcipher", dbname+"?_pragma_key=ltc-interop-passphrase&_pragma_cipher_page_size=4096")
		require.NoError(t, err)
		defer db.Close()

		var integrity string
		require.NoError(t, db.QueryRow("PRAGMA integrity_check;").Scan(&integrity))
		require.Equal(t, "ok", integrity)

		rows, err := db.Query("SELECT id, payload, digest FROM ltc_interop ORDER BY id")
		require.NoError(t, err)
		defer rows.Close()

		count := 0
		for rows.Next() {
			var id int
			var payload []byte
			var digest string
			require.NoError(t, rows.Scan(&id, &payload, &digest))
			sum := sha256.Sum256(payload)
			require.Equal(t, digest, hex.EncodeToString(sum[:]))
			require.Len(t, payload, 2048)
			count++
		}
		require.NoError(t, rows.Err())
		require.Equal(t, 16, count)
	})
}
