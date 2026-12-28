/*
** Windows CNG (bcrypt.h) hardware-accelerated crypto provider for SQLCipher 4.12.0.
** Compiled only on Windows when SQLCIPHER_CRYPTO_CUSTOM is enabled.
*/
#if defined(_WIN32) && defined(SQLCIPHER_CRYPTO_CUSTOM)

#if !defined(_WIN32_WINNT) || (_WIN32_WINNT < 0x0600)
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <stdlib.h>
#include <string.h>
#include "sqlite3.h"

#ifndef BCRYPT_SUCCESS
#define BCRYPT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#ifndef SQLCIPHER_DECRYPT
#define SQLCIPHER_DECRYPT 0
#endif
#ifndef SQLCIPHER_ENCRYPT
#define SQLCIPHER_ENCRYPT 1
#endif

#ifndef SQLCIPHER_HMAC_SHA1
#define SQLCIPHER_HMAC_SHA1 0
#endif
#ifndef SQLCIPHER_HMAC_SHA256
#define SQLCIPHER_HMAC_SHA256 1
#endif
#ifndef SQLCIPHER_HMAC_SHA512
#define SQLCIPHER_HMAC_SHA512 2
#endif

#ifndef SQLCIPHER_PBKDF2_HMAC_SHA1
#define SQLCIPHER_PBKDF2_HMAC_SHA1 0
#endif
#ifndef SQLCIPHER_PBKDF2_HMAC_SHA256
#define SQLCIPHER_PBKDF2_HMAC_SHA256 1
#endif
#ifndef SQLCIPHER_PBKDF2_HMAC_SHA512
#define SQLCIPHER_PBKDF2_HMAC_SHA512 2
#endif

#define SQLCIPHER_CNG_KEY_SZ   32
#define SQLCIPHER_CNG_IV_SZ    16
#define SQLCIPHER_CNG_BLOCK_SZ 16

/* Must match struct sqlcipher_provider in sqlite3.c (SQLCipher 4.12.0). */
typedef struct sqlcipher_provider sqlcipher_provider;
struct sqlcipher_provider {
  int (*init)(void);
  void (*shutdown)(void);
  const char* (*get_provider_name)(void *ctx);
  int (*add_random)(void *ctx, const void *buffer, int length);
  int (*random)(void *ctx, void *buffer, int length);
  int (*hmac)(void *ctx, int algorithm,
              const unsigned char *hmac_key, int key_sz,
              const unsigned char *in, int in_sz,
              const unsigned char *in2, int in2_sz,
              unsigned char *out);
  int (*kdf)(void *ctx, int algorithm,
             const unsigned char *pass, int pass_sz,
             const unsigned char *salt, int salt_sz,
             int workfactor,
             int key_sz, unsigned char *key);
  int (*cipher)(void *ctx, int mode,
                const unsigned char *key, int key_sz,
                const unsigned char *iv,
                const unsigned char *in, int in_sz,
                unsigned char *out);
  const char* (*get_cipher)(void *ctx);
  int (*get_key_sz)(void *ctx);
  int (*get_iv_sz)(void *ctx);
  int (*get_block_sz)(void *ctx);
  int (*get_hmac_sz)(void *ctx, int algorithm);
  int (*ctx_init)(void **ctx);
  int (*ctx_free)(void **ctx);
  int (*fips_status)(void *ctx);
  const char* (*get_provider_version)(void *ctx);
  sqlcipher_provider *next;
};

/* Global CNG algorithm handles: initialized once and shared across threads. */
static SRWLOCK g_cng_lock = SRWLOCK_INIT;
static volatile LONG g_cng_initialized = 0;
static BCRYPT_ALG_HANDLE g_aes_alg = NULL;
static BCRYPT_ALG_HANDLE g_hmac_sha1_alg = NULL;
static BCRYPT_ALG_HANDLE g_hmac_sha256_alg = NULL;
static BCRYPT_ALG_HANDLE g_hmac_sha512_alg = NULL;
static DWORD g_aes_obj_len = 0;
static DWORD g_hmac_sha1_obj_len = 0;
static DWORD g_hmac_sha256_obj_len = 0;
static DWORD g_hmac_sha512_obj_len = 0;
static DWORD g_hmac_max_obj_len = 0;

/* Per-codec context: caches AES key handle and reusable key/HMAC object buffers. */
typedef struct sqlcipher_cng_ctx {
  BCRYPT_KEY_HANDLE key_handle;
  PUCHAR key_obj;
  DWORD key_obj_len;
  unsigned char cached_key[SQLCIPHER_CNG_KEY_SZ];
  int cached_key_sz;
  int has_key;
  PUCHAR hmac_obj;
  DWORD hmac_obj_len;
} sqlcipher_cng_ctx;

static int sqlcipher_cng_ct_equal(const unsigned char *a, const unsigned char *b, size_t n) {
  size_t i;
  unsigned char diff = 0;
  for (i = 0; i < n; i++) {
    diff |= (unsigned char)(a[i] ^ b[i]);
  }
  return diff == 0;
}

static void sqlcipher_cng_close_globals_locked(void) {
  if (g_aes_alg != NULL) {
    BCryptCloseAlgorithmProvider(g_aes_alg, 0);
    g_aes_alg = NULL;
  }
  if (g_hmac_sha1_alg != NULL) {
    BCryptCloseAlgorithmProvider(g_hmac_sha1_alg, 0);
    g_hmac_sha1_alg = NULL;
  }
  if (g_hmac_sha256_alg != NULL) {
    BCryptCloseAlgorithmProvider(g_hmac_sha256_alg, 0);
    g_hmac_sha256_alg = NULL;
  }
  if (g_hmac_sha512_alg != NULL) {
    BCryptCloseAlgorithmProvider(g_hmac_sha512_alg, 0);
    g_hmac_sha512_alg = NULL;
  }
  g_aes_obj_len = 0;
  g_hmac_sha1_obj_len = 0;
  g_hmac_sha256_obj_len = 0;
  g_hmac_sha512_obj_len = 0;
  g_hmac_max_obj_len = 0;
  InterlockedExchange(&g_cng_initialized, 0);
}

static int sqlcipher_cng_open_hmac_alg(LPCWSTR alg_id, BCRYPT_ALG_HANDLE *out_alg, DWORD *out_obj_len) {
  NTSTATUS st;
  DWORD cb_res = 0;
  DWORD obj_len = 0;

  st = BCryptOpenAlgorithmProvider(out_alg, alg_id, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
  if (!BCRYPT_SUCCESS(st)) {
    *out_alg = NULL;
    return SQLITE_ERROR;
  }
  st = BCryptGetProperty(*out_alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb_res, 0);
  if (!BCRYPT_SUCCESS(st) || obj_len == 0) {
    BCryptCloseAlgorithmProvider(*out_alg, 0);
    *out_alg = NULL;
    return SQLITE_ERROR;
  }
  *out_obj_len = obj_len;
  return SQLITE_OK;
}

static int sqlcipher_cng_init(void) {
  NTSTATUS st;
  DWORD cb_res = 0;
  DWORD max_len = 0;

  AcquireSRWLockExclusive(&g_cng_lock);
  if (InterlockedCompareExchange(&g_cng_initialized, 0, 0) != 0) {
    ReleaseSRWLockExclusive(&g_cng_lock);
    return SQLITE_OK;
  }

  st = BCryptOpenAlgorithmProvider(&g_aes_alg, BCRYPT_AES_ALGORITHM, NULL, 0);
  if (!BCRYPT_SUCCESS(st)) {
    goto error;
  }
  st = BCryptSetProperty(
      g_aes_alg,
      BCRYPT_CHAINING_MODE,
      (PUCHAR)BCRYPT_CHAIN_MODE_CBC,
      (ULONG)sizeof(BCRYPT_CHAIN_MODE_CBC),
      0);
  if (!BCRYPT_SUCCESS(st)) {
    goto error;
  }
  st = BCryptGetProperty(
      g_aes_alg,
      BCRYPT_OBJECT_LENGTH,
      (PUCHAR)&g_aes_obj_len,
      (ULONG)sizeof(g_aes_obj_len),
      &cb_res,
      0);
  if (!BCRYPT_SUCCESS(st) || g_aes_obj_len == 0) {
    goto error;
  }

  if (sqlcipher_cng_open_hmac_alg(BCRYPT_SHA1_ALGORITHM, &g_hmac_sha1_alg, &g_hmac_sha1_obj_len) != SQLITE_OK) {
    goto error;
  }
  if (sqlcipher_cng_open_hmac_alg(BCRYPT_SHA256_ALGORITHM, &g_hmac_sha256_alg, &g_hmac_sha256_obj_len) != SQLITE_OK) {
    goto error;
  }
  if (sqlcipher_cng_open_hmac_alg(BCRYPT_SHA512_ALGORITHM, &g_hmac_sha512_alg, &g_hmac_sha512_obj_len) != SQLITE_OK) {
    goto error;
  }

  max_len = g_hmac_sha1_obj_len;
  if (g_hmac_sha256_obj_len > max_len) {
    max_len = g_hmac_sha256_obj_len;
  }
  if (g_hmac_sha512_obj_len > max_len) {
    max_len = g_hmac_sha512_obj_len;
  }
  g_hmac_max_obj_len = max_len;
  InterlockedExchange(&g_cng_initialized, 1);

  ReleaseSRWLockExclusive(&g_cng_lock);
  return SQLITE_OK;

error:
  sqlcipher_cng_close_globals_locked();
  ReleaseSRWLockExclusive(&g_cng_lock);
  return SQLITE_ERROR;
}

static void sqlcipher_cng_shutdown(void) {
  AcquireSRWLockExclusive(&g_cng_lock);
  sqlcipher_cng_close_globals_locked();
  ReleaseSRWLockExclusive(&g_cng_lock);
}

static const char* sqlcipher_cng_get_provider_name(void *ctx) {
  (void)ctx;
  return "cng";
}

static const char* sqlcipher_cng_get_provider_version(void *ctx) {
  (void)ctx;
  return "1.0";
}

static int sqlcipher_cng_add_random(void *ctx, const void *buffer, int length) {
  (void)ctx;
  (void)buffer;
  (void)length;
  return SQLITE_OK;
}

static int sqlcipher_cng_random(void *ctx, void *buffer, int length) {
  NTSTATUS st;
  (void)ctx;
  if (length < 0) {
    return SQLITE_ERROR;
  }
  if (length == 0) {
    return SQLITE_OK;
  }
  if (buffer == NULL) {
    return SQLITE_ERROR;
  }
  st = BCryptGenRandom(NULL, (PUCHAR)buffer, (ULONG)length, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  return BCRYPT_SUCCESS(st) ? SQLITE_OK : SQLITE_ERROR;
}

static int sqlcipher_cng_get_hmac_sz(void *ctx, int algorithm) {
  (void)ctx;
  switch (algorithm) {
    case SQLCIPHER_HMAC_SHA1:
      return 20;
    case SQLCIPHER_HMAC_SHA256:
      return 32;
    case SQLCIPHER_HMAC_SHA512:
      return 64;
    default:
      return 0;
  }
}

static int sqlcipher_cng_hmac(
  void *ctx, int algorithm,
  const unsigned char *hmac_key, int key_sz,
  const unsigned char *in, int in_sz,
  const unsigned char *in2, int in2_sz,
  unsigned char *out
) {
  BCRYPT_ALG_HANDLE alg = NULL;
  BCRYPT_HASH_HANDLE h_hash = NULL;
  DWORD obj_len = 0;
  DWORD digest_len = 0;
  PUCHAR hash_obj = NULL;
  int heap_alloc = 0;
  unsigned char empty_byte = 0;
  PUCHAR key_ptr;
  NTSTATUS st;
  int rc = SQLITE_ERROR;
  sqlcipher_cng_ctx *c = (sqlcipher_cng_ctx *)ctx;

  if (in == NULL || out == NULL || in_sz < 0 || key_sz < 0) {
    return SQLITE_ERROR;
  }
  if (hmac_key == NULL && key_sz > 0) {
    return SQLITE_ERROR;
  }
  if (in2 != NULL && in2_sz < 0) {
    return SQLITE_ERROR;
  }
  if (InterlockedCompareExchange(&g_cng_initialized, 0, 0) == 0 && sqlcipher_cng_init() != SQLITE_OK) {
    return SQLITE_ERROR;
  }

  switch (algorithm) {
    case SQLCIPHER_HMAC_SHA1:
      alg = g_hmac_sha1_alg;
      obj_len = g_hmac_sha1_obj_len;
      digest_len = 20;
      break;
    case SQLCIPHER_HMAC_SHA256:
      alg = g_hmac_sha256_alg;
      obj_len = g_hmac_sha256_obj_len;
      digest_len = 32;
      break;
    case SQLCIPHER_HMAC_SHA512:
      alg = g_hmac_sha512_alg;
      obj_len = g_hmac_sha512_obj_len;
      digest_len = 64;
      break;
    default:
      return SQLITE_ERROR;
  }

  if (alg == NULL || obj_len == 0) {
    return SQLITE_ERROR;
  }

  if (c != NULL && c->hmac_obj != NULL && c->hmac_obj_len >= obj_len) {
    hash_obj = c->hmac_obj;
  } else {
    hash_obj = (PUCHAR)malloc(obj_len);
    if (hash_obj == NULL) {
      return SQLITE_NOMEM;
    }
    heap_alloc = 1;
  }

  key_ptr = (key_sz > 0) ? (PUCHAR)hmac_key : &empty_byte;
  st = BCryptCreateHash(alg, &h_hash, hash_obj, obj_len, key_ptr, (ULONG)key_sz, 0);
  if (!BCRYPT_SUCCESS(st)) {
    goto cleanup;
  }

  if (in_sz > 0) {
    st = BCryptHashData(h_hash, (PUCHAR)in, (ULONG)in_sz, 0);
    if (!BCRYPT_SUCCESS(st)) {
      goto cleanup;
    }
  }
  if (in2 != NULL && in2_sz > 0) {
    st = BCryptHashData(h_hash, (PUCHAR)in2, (ULONG)in2_sz, 0);
    if (!BCRYPT_SUCCESS(st)) {
      goto cleanup;
    }
  }

  st = BCryptFinishHash(h_hash, (PUCHAR)out, digest_len, 0);
  if (!BCRYPT_SUCCESS(st)) {
    goto cleanup;
  }

  rc = SQLITE_OK;

cleanup:
  if (h_hash != NULL) {
    BCryptDestroyHash(h_hash);
  }
  if (hash_obj != NULL) {
    SecureZeroMemory(hash_obj, obj_len);
    if (heap_alloc) {
      free(hash_obj);
    }
  }
  return rc;
}

static int sqlcipher_cng_kdf(
  void *ctx, int algorithm,
  const unsigned char *pass, int pass_sz,
  const unsigned char *salt, int salt_sz,
  int workfactor,
  int key_sz, unsigned char *key
) {
  BCRYPT_ALG_HANDLE alg = NULL;
  unsigned char empty_byte = 0;
  PUCHAR pass_ptr;
  PUCHAR salt_ptr;
  NTSTATUS st;
  (void)ctx;

  if (pass_sz < 0 || salt_sz < 0 || workfactor <= 0 || key_sz <= 0 || key == NULL) {
    return SQLITE_ERROR;
  }
  if ((pass == NULL && pass_sz > 0) || (salt == NULL && salt_sz > 0)) {
    return SQLITE_ERROR;
  }
  if (InterlockedCompareExchange(&g_cng_initialized, 0, 0) == 0 && sqlcipher_cng_init() != SQLITE_OK) {
    return SQLITE_ERROR;
  }

  switch (algorithm) {
    case SQLCIPHER_PBKDF2_HMAC_SHA1:
      alg = g_hmac_sha1_alg;
      break;
    case SQLCIPHER_PBKDF2_HMAC_SHA256:
      alg = g_hmac_sha256_alg;
      break;
    case SQLCIPHER_PBKDF2_HMAC_SHA512:
      alg = g_hmac_sha512_alg;
      break;
    default:
      return SQLITE_ERROR;
  }
  if (alg == NULL) {
    return SQLITE_ERROR;
  }

  pass_ptr = (pass_sz > 0) ? (PUCHAR)pass : &empty_byte;
  salt_ptr = (salt_sz > 0) ? (PUCHAR)salt : &empty_byte;

  st = BCryptDeriveKeyPBKDF2(
      alg,
      pass_ptr, (ULONG)pass_sz,
      salt_ptr, (ULONG)salt_sz,
      (ULONGLONG)workfactor,
      (PUCHAR)key, (ULONG)key_sz,
      0);
  return BCRYPT_SUCCESS(st) ? SQLITE_OK : SQLITE_ERROR;
}

static int sqlcipher_cng_cipher(
  void *ctx, int mode,
  const unsigned char *key, int key_sz,
  const unsigned char *iv,
  const unsigned char *in, int in_sz,
  unsigned char *out
) {
  sqlcipher_cng_ctx *c = (sqlcipher_cng_ctx *)ctx;
  BCRYPT_KEY_HANDLE key_handle = NULL;
  PUCHAR tmp_key_obj = NULL;
  DWORD tmp_key_obj_len = 0;
  UCHAR iv_copy[SQLCIPHER_CNG_IV_SZ];
  ULONG out_len = 0;
  NTSTATUS st;
  int rc = SQLITE_ERROR;

  if (key == NULL || key_sz != SQLCIPHER_CNG_KEY_SZ || iv == NULL || in == NULL || out == NULL) {
    return SQLITE_ERROR;
  }
  if (in_sz < 0 || (in_sz % SQLCIPHER_CNG_BLOCK_SZ) != 0) {
    return SQLITE_ERROR;
  }
  if (in_sz == 0) {
    return SQLITE_OK;
  }
  if (InterlockedCompareExchange(&g_cng_initialized, 0, 0) == 0 && sqlcipher_cng_init() != SQLITE_OK) {
    return SQLITE_ERROR;
  }
  if (g_aes_alg == NULL || g_aes_obj_len == 0) {
    return SQLITE_ERROR;
  }

  if (c != NULL && c->key_obj != NULL && c->key_obj_len >= g_aes_obj_len) {
    if (!c->has_key || c->cached_key_sz != key_sz ||
        !sqlcipher_cng_ct_equal(c->cached_key, key, (size_t)key_sz)) {
      if (c->key_handle != NULL) {
        BCryptDestroyKey(c->key_handle);
        c->key_handle = NULL;
      }
      SecureZeroMemory(c->key_obj, c->key_obj_len);
      SecureZeroMemory(c->cached_key, sizeof(c->cached_key));
      c->has_key = 0;
      c->cached_key_sz = 0;

      st = BCryptGenerateSymmetricKey(
          g_aes_alg,
          &c->key_handle,
          c->key_obj,
          c->key_obj_len,
          (PUCHAR)key,
          (ULONG)key_sz,
          0);
      if (!BCRYPT_SUCCESS(st)) {
        c->key_handle = NULL;
        SecureZeroMemory(c->key_obj, c->key_obj_len);
        return SQLITE_ERROR;
      }
      memcpy(c->cached_key, key, (size_t)key_sz);
      c->cached_key_sz = key_sz;
      c->has_key = 1;
    }
    key_handle = c->key_handle;
  } else {
    tmp_key_obj_len = g_aes_obj_len;
    tmp_key_obj = (PUCHAR)malloc(tmp_key_obj_len);
    if (tmp_key_obj == NULL) {
      return SQLITE_NOMEM;
    }
    st = BCryptGenerateSymmetricKey(
        g_aes_alg,
        &key_handle,
        tmp_key_obj,
        tmp_key_obj_len,
        (PUCHAR)key,
        (ULONG)key_sz,
        0);
    if (!BCRYPT_SUCCESS(st)) {
      key_handle = NULL;
      goto cleanup;
    }
  }

  /* BCryptEncrypt/BCryptDecrypt overwrite pbIV in place; always pass a local copy. */
  memcpy(iv_copy, iv, SQLCIPHER_CNG_IV_SZ);

  if (mode == SQLCIPHER_ENCRYPT) {
    st = BCryptEncrypt(
        key_handle,
        (PUCHAR)in, (ULONG)in_sz,
        NULL,
        iv_copy, SQLCIPHER_CNG_IV_SZ,
        (PUCHAR)out, (ULONG)in_sz,
        &out_len,
        0);
  } else if (mode == SQLCIPHER_DECRYPT) {
    st = BCryptDecrypt(
        key_handle,
        (PUCHAR)in, (ULONG)in_sz,
        NULL,
        iv_copy, SQLCIPHER_CNG_IV_SZ,
        (PUCHAR)out, (ULONG)in_sz,
        &out_len,
        0);
  } else {
    goto cleanup;
  }

  if (!BCRYPT_SUCCESS(st) || out_len != (ULONG)in_sz) {
    goto cleanup;
  }

  rc = SQLITE_OK;

cleanup:
  SecureZeroMemory(iv_copy, sizeof(iv_copy));
  if (tmp_key_obj != NULL) {
    if (key_handle != NULL) {
      BCryptDestroyKey(key_handle);
    }
    SecureZeroMemory(tmp_key_obj, tmp_key_obj_len);
    free(tmp_key_obj);
  }
  return rc;
}

static const char* sqlcipher_cng_get_cipher(void *ctx) {
  (void)ctx;
  return "aes-256-cbc";
}

static int sqlcipher_cng_get_key_sz(void *ctx) {
  (void)ctx;
  return SQLCIPHER_CNG_KEY_SZ;
}

static int sqlcipher_cng_get_iv_sz(void *ctx) {
  (void)ctx;
  return SQLCIPHER_CNG_IV_SZ;
}

static int sqlcipher_cng_get_block_sz(void *ctx) {
  (void)ctx;
  return SQLCIPHER_CNG_BLOCK_SZ;
}

static int sqlcipher_cng_ctx_init(void **ctx) {
  sqlcipher_cng_ctx *c;
  if (ctx == NULL) {
    return SQLITE_ERROR;
  }
  *ctx = NULL;
  if (sqlcipher_cng_init() != SQLITE_OK) {
    return SQLITE_ERROR;
  }
  c = (sqlcipher_cng_ctx *)calloc(1, sizeof(sqlcipher_cng_ctx));
  if (c == NULL) {
    return SQLITE_NOMEM;
  }
  c->key_obj = (PUCHAR)malloc(g_aes_obj_len);
  if (c->key_obj == NULL) {
    free(c);
    return SQLITE_NOMEM;
  }
  c->key_obj_len = g_aes_obj_len;

  c->hmac_obj = (PUCHAR)malloc(g_hmac_max_obj_len);
  if (c->hmac_obj == NULL) {
    SecureZeroMemory(c->key_obj, c->key_obj_len);
    free(c->key_obj);
    free(c);
    return SQLITE_NOMEM;
  }
  c->hmac_obj_len = g_hmac_max_obj_len;

  *ctx = c;
  return SQLITE_OK;
}

static int sqlcipher_cng_ctx_free(void **ctx) {
  sqlcipher_cng_ctx *c;
  if (ctx == NULL || *ctx == NULL) {
    return SQLITE_OK;
  }
  c = (sqlcipher_cng_ctx *)(*ctx);
  if (c->key_handle != NULL) {
    BCryptDestroyKey(c->key_handle);
    c->key_handle = NULL;
  }
  if (c->key_obj != NULL) {
    SecureZeroMemory(c->key_obj, c->key_obj_len);
    free(c->key_obj);
    c->key_obj = NULL;
  }
  if (c->hmac_obj != NULL) {
    SecureZeroMemory(c->hmac_obj, c->hmac_obj_len);
    free(c->hmac_obj);
    c->hmac_obj = NULL;
  }
  SecureZeroMemory(c, sizeof(*c));
  free(c);
  *ctx = NULL;
  return SQLITE_OK;
}

static int sqlcipher_cng_fips_status(void *ctx) {
  BOOLEAN fips = FALSE;
  (void)ctx;
  return (BCRYPT_SUCCESS(BCryptGetFipsAlgorithmMode(&fips)) && fips) ? 1 : 0;
}

int sqlcipher_cng_setup(sqlcipher_provider *p) {
  if (p == NULL) {
    return SQLITE_ERROR;
  }
  p->init = sqlcipher_cng_init;
  p->shutdown = sqlcipher_cng_shutdown;
  p->get_provider_name = sqlcipher_cng_get_provider_name;
  p->add_random = sqlcipher_cng_add_random;
  p->random = sqlcipher_cng_random;
  p->hmac = sqlcipher_cng_hmac;
  p->kdf = sqlcipher_cng_kdf;
  p->cipher = sqlcipher_cng_cipher;
  p->get_cipher = sqlcipher_cng_get_cipher;
  p->get_key_sz = sqlcipher_cng_get_key_sz;
  p->get_iv_sz = sqlcipher_cng_get_iv_sz;
  p->get_block_sz = sqlcipher_cng_get_block_sz;
  p->get_hmac_sz = sqlcipher_cng_get_hmac_sz;
  p->ctx_init = sqlcipher_cng_ctx_init;
  p->ctx_free = sqlcipher_cng_ctx_free;
  p->fips_status = sqlcipher_cng_fips_status;
  p->get_provider_version = sqlcipher_cng_get_provider_version;
  p->next = NULL;
  return SQLITE_OK;
}

#endif /* defined(_WIN32) && defined(SQLCIPHER_CRYPTO_CUSTOM) */
