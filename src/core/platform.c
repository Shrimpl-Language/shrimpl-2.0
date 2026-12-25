// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/platform.h"

#include <ctype.h>
#include <errno.h>
#include <sys/stat.h>

#ifdef _WIN32
  #define WIN32_LEAN_AND_MEAN
  #include <direct.h>
  #include <fcntl.h>
  #include <io.h>
  #include <windows.h>
#else
  #include <dirent.h>
  #include <limits.h>
  #include <strings.h>
  #include <sys/time.h>
  #include <time.h>
  #include <unistd.h>
  #ifdef __APPLE__
    #include <mach-o/dyld.h>
  #endif
#endif

int sh_strcasecmp(const char *a, const char *b) {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
#ifdef _WIN32
    return _stricmp(a, b);
#else
    return strcasecmp(a, b);
#endif
}

int sh_strncasecmp(const char *a, const char *b, size_t n) {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
#ifdef _WIN32
    return _strnicmp(a, b, n);
#else
    return strncasecmp(a, b, n);
#endif
}

char *sh_realpath(const char *path) {
    if (!path) return NULL;
#ifdef _WIN32
    char resolved[MAX_PATH];
    if (_fullpath(resolved, path, MAX_PATH) != NULL) {
        return sh_strdup(resolved);
    }
    return sh_strdup(path);
#else
    char resolved[PATH_MAX];
    if (realpath(path, resolved) != NULL) {
        return sh_strdup(resolved);
    }
    return sh_strdup(path);
#endif
}

bool sh_path_exists(const char *path) {
    if (!path || !path[0]) return false;
#ifdef _WIN32
    struct _stat st;
    return _stat(path, &st) == 0;
#else
    struct stat st;
    return stat(path, &st) == 0;
#endif
}

bool sh_is_dir(const char *path) {
    if (!path || !path[0]) return false;
#ifdef _WIN32
    struct _stat st;
    if (_stat(path, &st) != 0) return false;
    return (st.st_mode & _S_IFDIR) != 0;
#else
    struct stat st;
    if (stat(path, &st) != 0) return false;
    return S_ISDIR(st.st_mode);
#endif
}

static bool mkdir_single(const char *p) {
    if (!p || !p[0]) return true;
    if (sh_is_dir(p)) return true;
#ifdef _WIN32
    if (_mkdir(p) == 0 || errno == EEXIST) return true;
#else
    if (mkdir(p, 0755) == 0 || errno == EEXIST) return true;
#endif
    return false;
}

bool sh_mkdir_p(const char *path) {
    if (!path || !path[0]) return false;
    char *copy = sh_strdup(path);
    size_t len = strlen(copy);
    while (len > 1 && (copy[len - 1] == '/' || copy[len - 1] == '\\')) {
        copy[--len] = '\0';
    }
    for (size_t i = 1; i < len; i++) {
        if (copy[i] == '/' || copy[i] == '\\') {
#ifdef _WIN32
            if (i == 2 && copy[1] == ':') continue;
#endif
            char saved = copy[i];
            copy[i] = '\0';
            mkdir_single(copy);
            copy[i] = saved;
        }
    }
    bool ok = mkdir_single(copy);
    free(copy);
    return ok;
}

bool sh_make_executable(const char *path) {
    if (!path) return false;
#ifdef _WIN32
    return true;
#else
    return chmod(path, 0755) == 0;
#endif
}

bool sh_remove_file(const char *path) {
    if (!path) return false;
    return remove(path) == 0;
}

bool sh_list_dir_entries(const char *dir, char ***out_names, size_t *out_count) {
    *out_names = NULL;
    *out_count = 0;
    if (!dir || !dir[0]) return false;

    char **names = NULL;
    size_t count = 0, cap = 0;
#ifdef _WIN32
    ShStrBuf pat;
    sh_sb_init(&pat);
    sh_sb_printf(&pat, "%s\\*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat.data, &fd);
    sh_sb_free(&pat);
    if (h == INVALID_HANDLE_VALUE) return false;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        char *dup = sh_strdup(fd.cFileName);
        SH_DA_PUSH(names, count, cap, dup);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    DIR *d = opendir(dir);
    if (!d) return false;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char *dup = sh_strdup(de->d_name);
        SH_DA_PUSH(names, count, cap, dup);
    }
    closedir(d);
#endif
    *out_names = names;
    *out_count = count;
    return true;
}

bool sh_remove_tree(const char *path) {
    if (!path || !sh_path_exists(path)) return false;
    if (!sh_is_dir(path)) return remove(path) == 0;
    char **entries = NULL;
    size_t count = 0;
    if (sh_list_dir_entries(path, &entries, &count)) {
        for (size_t i = 0; i < count; i++) {
            ShStrBuf child;
            sh_sb_init(&child);
            sh_sb_printf(&child, "%s/%s", path, entries[i]);
            sh_remove_tree(child.data);
            sh_sb_free(&child);
            free(entries[i]);
        }
        free(entries);
    }
#ifdef _WIN32
    return _rmdir(path) == 0;
#else
    return rmdir(path) == 0;
#endif
}

char *sh_platform_self_exe(const char *argv0) {
#ifdef _WIN32
    char buf[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) return sh_strdup(buf);
#elif defined(__APPLE__)
    uint32_t sz = 0;
    _NSGetExecutablePath(NULL, &sz);
    if (sz > 0) {
        char *buf = sh_malloc(sz + 1);
        if (_NSGetExecutablePath(buf, &sz) == 0) {
            char *rp = sh_realpath(buf);
            free(buf);
            return rp;
        }
        free(buf);
    }
#elif defined(__linux__)
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        return sh_strdup(buf);
    }
#endif
    return sh_strdup(argv0 ? argv0 : "shrimpl");
}

int64_t sh_now_ms(void) {
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    /* Convert 100ns ticks since 1601 to ms since 1970 */
    return (int64_t)((uli.QuadPart - 116444736000000000ULL) / 10000ULL);
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (int64_t)tv.tv_sec * 1000 + (int64_t)(tv.tv_usec / 1000);
#endif
}

void sh_sleep_ms(uint64_t ms) {
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    nanosleep(&ts, NULL);
#endif
}

void sh_set_binary_stdio(void) {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
}

bool sh_is_tty(FILE *f) {
    if (!f) return false;
#ifdef _WIN32
    return _isatty(_fileno(f)) != 0;
#else
    return isatty(fileno(f)) != 0;
#endif
}

bool sh_setenv(const char *name, const char *value) {
    if (!name || !name[0]) return false;
#ifdef _WIN32
    return _putenv_s(name, value ? value : "") == 0;
#else
    return setenv(name, value ? value : "", 1) == 0;
#endif
}

const char *sh_temp_dir(void) {
#ifdef _WIN32
    const char *t = getenv("TEMP");
    if (t && t[0]) return t;
    t = getenv("TMP");
    if (t && t[0]) return t;
    return ".";
#else
    const char *t = getenv("TMPDIR");
    if (t && t[0]) return t;
    return "/tmp";
#endif
}
