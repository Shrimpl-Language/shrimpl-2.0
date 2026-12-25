// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/platform_net.h"

#ifdef _WIN32
static bool g_wsa_ready = false;

bool sh_net_init(void) {
    if (g_wsa_ready) return true;
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;
    g_wsa_ready = true;
    return true;
}

void sh_sock_close(sh_socket_t s) {
    if (s != SH_INVALID_SOCKET) closesocket(s);
}

void sh_sock_set_timeout(sh_socket_t s, int timeout_ms) {
    DWORD tv = (DWORD)(timeout_ms > 0 ? timeout_ms : 15000);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
}

int sh_sock_poll_read(sh_socket_t s, int timeout_ms) {
    WSAPOLLFD pfd;
    pfd.fd = s;
    pfd.events = POLLRDNORM;
    pfd.revents = 0;
    return WSAPoll(&pfd, 1, timeout_ms);
}

int sh_sock_send(sh_socket_t s, const void *buf, size_t len) {
    return send(s, (const char *)buf, (int)len, 0);
}

int sh_sock_recv(sh_socket_t s, void *buf, size_t len) {
    return recv(s, (char *)buf, (int)len, 0);
}

void sh_mutex_init(sh_mutex_t *m) { InitializeCriticalSection(m); }
void sh_mutex_destroy(sh_mutex_t *m) { DeleteCriticalSection(m); }
void sh_mutex_lock(sh_mutex_t *m) { EnterCriticalSection(m); }
void sh_mutex_unlock(sh_mutex_t *m) { LeaveCriticalSection(m); }

void sh_cond_init(sh_cond_t *c) { InitializeConditionVariable(c); }
void sh_cond_destroy(sh_cond_t *c) { (void)c; }
void sh_cond_wait(sh_cond_t *c, sh_mutex_t *m) { SleepConditionVariableCS(c, m, INFINITE); }
void sh_cond_signal(sh_cond_t *c) { WakeConditionVariable(c); }
void sh_cond_broadcast(sh_cond_t *c) { WakeAllConditionVariable(c); }

typedef struct {
    sh_thread_fn fn;
    void *arg;
} WinThreadStart;

static DWORD WINAPI win_thread_trampoline(LPVOID p) {
    WinThreadStart *st = (WinThreadStart *)p;
    sh_thread_fn fn = st->fn;
    void *arg = st->arg;
    free(st);
    fn(arg);
    return 0;
}

bool sh_thread_create(sh_thread_t *t, sh_thread_fn fn, void *arg) {
    WinThreadStart *st = sh_malloc(sizeof(WinThreadStart));
    st->fn = fn;
    st->arg = arg;
    HANDLE h = CreateThread(NULL, 2u * 1024u * 1024u, win_thread_trampoline, st, 0, NULL);
    if (!h) {
        free(st);
        return false;
    }
    *t = h;
    return true;
}

void sh_thread_join(sh_thread_t t) {
    if (t) {
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
    }
}

#else

bool sh_net_init(void) { return true; }

void sh_sock_close(sh_socket_t s) {
    if (s >= 0) close(s);
}

void sh_sock_set_timeout(sh_socket_t s, int timeout_ms) {
    int ms = timeout_ms > 0 ? timeout_ms : 15000;
    struct timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

int sh_sock_poll_read(sh_socket_t s, int timeout_ms) {
    struct pollfd pfd;
    pfd.fd = s;
    pfd.events = POLLIN;
    pfd.revents = 0;
    return poll(&pfd, 1, timeout_ms);
}

int sh_sock_send(sh_socket_t s, const void *buf, size_t len) {
    return (int)send(s, buf, len, 0);
}

int sh_sock_recv(sh_socket_t s, void *buf, size_t len) {
    return (int)recv(s, buf, len, 0);
}

void sh_mutex_init(sh_mutex_t *m) { pthread_mutex_init(m, NULL); }
void sh_mutex_destroy(sh_mutex_t *m) { pthread_mutex_destroy(m); }
void sh_mutex_lock(sh_mutex_t *m) { pthread_mutex_lock(m); }
void sh_mutex_unlock(sh_mutex_t *m) { pthread_mutex_unlock(m); }

void sh_cond_init(sh_cond_t *c) { pthread_cond_init(c, NULL); }
void sh_cond_destroy(sh_cond_t *c) { pthread_cond_destroy(c); }
void sh_cond_wait(sh_cond_t *c, sh_mutex_t *m) { pthread_cond_wait(c, m); }
void sh_cond_signal(sh_cond_t *c) { pthread_cond_signal(c); }
void sh_cond_broadcast(sh_cond_t *c) { pthread_cond_broadcast(c); }

bool sh_thread_create(sh_thread_t *t, sh_thread_fn fn, void *arg) {
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 2u * 1024u * 1024u);
    int rc = pthread_create(t, &attr, fn, arg);
    pthread_attr_destroy(&attr);
    return rc == 0;
}

void sh_thread_join(sh_thread_t t) {
    pthread_join(t, NULL);
}
#endif
