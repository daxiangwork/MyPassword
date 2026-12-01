#ifndef VAULT_CORE_H
#define VAULT_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * MyPassword 核心的 C 接口。macOS 界面只通过这些函数碰密码学。
 * 调用方串行使用。不要把主密码或条目内容写进日志。
 *
 * 口令以 UTF-8 字节传入，不必以 NUL 结尾。核心会做 NFKD。
 * crypto_pwhash 会清掉自己收到的那份副本；界面自己的缓冲仍要在调用后清掉。
 */

#define VAULT_OK 0
#define VAULT_ERR_PASSWORD 1
#define VAULT_ERR_KEYFILE 2
#define VAULT_ERR_OPEN 3
#define VAULT_ERR_KDF_PARAMS 4
#define VAULT_ERR_IO 5
#define VAULT_ERR_LOCKED 6
#define VAULT_ERR_ARGS 7
#define VAULT_ERR_NOT_FOUND 8
#define VAULT_ERR_INTERNAL 10

#define VAULT_AUTOLOCK_IDLE_SECONDS 300
#define VAULT_CLIPBOARD_CLEAR_SECONDS 20

typedef struct vault_session vault_session;

int vault_create(
    const char *vault_path,
    const char *keyfile_path,
    int password_only,
    const uint8_t *password,
    size_t password_len,
    vault_session **out_session,
    char *err_buf,
    size_t err_buf_len);

int vault_unlock(
    const char *vault_path,
    const char *keyfile_path,
    const uint8_t *password,
    size_t password_len,
    vault_session **out_session,
    char *err_buf,
    size_t err_buf_len);

void vault_lock(vault_session *session);
void vault_session_free(vault_session *session);

int vault_requires_keyfile(
    const char *vault_path,
    int *out_required,
    char *err_buf,
    size_t err_buf_len);

uint32_t vault_entry_count(const vault_session *session);

int vault_entry_summary(
    const vault_session *session,
    uint32_t index,
    uint8_t id_out[16],
    char *title,
    size_t title_cap,
    char *username,
    size_t username_cap,
    char *err_buf,
    size_t err_buf_len);

int vault_entry_get(
    const vault_session *session,
    const uint8_t id[16],
    char *title,
    size_t title_cap,
    char *url,
    size_t url_cap,
    char *username,
    size_t username_cap,
    char *password,
    size_t password_cap,
    char *notes,
    size_t notes_cap,
    int64_t *created_unix_ms,
    int64_t *modified_unix_ms,
    char *err_buf,
    size_t err_buf_len);

/* id 为 NULL 时新建。成功后 id_out 收到 16 字节记录号。会立刻写入磁盘。 */
int vault_entry_upsert(
    vault_session *session,
    const uint8_t *id,
    const char *title,
    const char *url,
    const char *username,
    const char *password,
    const char *notes,
    uint8_t id_out[16],
    char *err_buf,
    size_t err_buf_len);

int vault_entry_delete(
    vault_session *session,
    const uint8_t id[16],
    char *err_buf,
    size_t err_buf_len);

int vault_search(
    const vault_session *session,
    const char *query,
    uint32_t *indexes_out,
    uint32_t *count_inout,
    char *err_buf,
    size_t err_buf_len);

int vault_change_master_password(
    vault_session *session,
    const uint8_t *current_password,
    size_t current_len,
    const uint8_t *new_password,
    size_t new_len,
    char *err_buf,
    size_t err_buf_len);

int vault_change_keyfile(
    vault_session *session,
    const uint8_t *current_password,
    size_t current_len,
    const char *new_keyfile_path,
    char *err_buf,
    size_t err_buf_len);

int vault_disable_keyfile(
    vault_session *session,
    const uint8_t *current_password,
    size_t current_len,
    char *err_buf,
    size_t err_buf_len);

int vault_backup_copy(
    const vault_session *session,
    const char *dest_path,
    char *err_buf,
    size_t err_buf_len);

int vault_generate_password(
    size_t length,
    int use_lower,
    int use_upper,
    int use_digits,
    int use_symbols,
    char *out,
    size_t out_cap,
    char *err_buf,
    size_t err_buf_len);

/* 只有当前剪贴板内容仍等于本次写入时，界面才应该清除。 */
int vault_clipboard_still_ours(const char *written, const char *current);

uint32_t vault_failure_delay_ms(uint32_t consecutive_failures);

void vault_memzero(void *ptr, size_t len);

const char *vault_core_version(void);

#ifdef __cplusplus
}
#endif

#endif
