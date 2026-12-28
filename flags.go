package sqlite3

//go:generate go run ./scripts/generate_namespace.go

/*
// Isolate the SQLite API, C helpers and exported Go callbacks from mattn/go-sqlite3.
#cgo CFLAGS: -include ${SRCDIR}/sqlcipher_namespace.h

// make go-sqlite3 use embedded library without code changes
#cgo CFLAGS: -DUSE_LIBSQLITE3

// enable encryption codec in sqlite
#cgo CFLAGS: -DSQLITE_HAS_CODEC

// SQLCipher 4.7.0 Breaking Change
// Requires defining
//   `SQLITE_EXTRA_INIT=sqlcipher_extra_init` and
//   `SQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown`
// at compile time for optimized library initialization and cleanup
#cgo CFLAGS: -DSQLITE_EXTRA_INIT=sqlcipher_extra_init
#cgo CFLAGS: -DSQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown

// use memory for temporay storage in sqlite
#cgo CFLAGS: -DSQLITE_TEMP_STORE=2

// FTS5 is always available so that RegisterFTS5Tokenizer works without build
// tags; sqlite3_opt_fts5.go keeps the upstream tag file and repeats the same
// definition harmlessly.
#cgo CFLAGS: -DSQLITE_ENABLE_FTS5
#cgo LDFLAGS: -lm

// platform crypto provider selection:
// - macOS: native CommonCrypto hardware-accelerated AES/SHA
// - Windows: native CNG (bcrypt.h) hardware-accelerated AES/SHA
// - Linux/other: bundled LibTomCrypt
#cgo darwin CFLAGS: -DSQLCIPHER_CRYPTO_CC
#cgo darwin LDFLAGS: -framework Security -framework CoreFoundation
#cgo windows CFLAGS: -DSQLCIPHER_CRYPTO_CUSTOM=sqlcipher_cng_setup
#cgo windows LDFLAGS: -lbcrypt
#cgo !darwin,!windows CFLAGS: -DSQLCIPHER_CRYPTO_LIBTOMCRYPT -DLTC_NO_ASM

// disable assertions
#cgo CFLAGS: -DNDEBUG

// set operating specific sqlite flags
#cgo linux CFLAGS: -DSQLITE_OS_UNIX=1
#cgo windows CFLAGS: -DSQLITE_OS_WIN=1
*/
import "C"
