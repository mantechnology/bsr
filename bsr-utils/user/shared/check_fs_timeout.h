/* user-space filesystem check timeout, in seconds. */
#ifndef CHECK_FS_TIMEOUT_H
#define CHECK_FS_TIMEOUT_H

/* Zero waits for completion without a time limit. */
#define CHECK_FS_TIMEOUT_DEFAULT 0U
#define CHECK_FS_TIMEOUT_MAX 86400U

/* Timeout and volume protection failures must not permit full-sync fallback. */
#define CHECK_FS_TIMEOUT_EXIT_CODE 20
#define CHECK_FS_VOLUME_ERROR 21

static inline int parse_check_fs_timeout(const char *text, unsigned int *seconds)
{
    unsigned int value = 0;
    const unsigned char *p = (const unsigned char *)text;
    if (!p || !*p)
        return 0;
    for (; *p; p++) {
        if (*p < '0' || *p > '9' ||
            value > (CHECK_FS_TIMEOUT_MAX - (*p - '0')) / 10)
            return 0;
        value = value * 10 + (*p - '0');
    }
    *seconds = value;
    return 1;
}
#endif
