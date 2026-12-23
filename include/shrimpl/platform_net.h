// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#ifndef SHRIMPL_PLATFORM_NET_H
#define SHRIMPL_PLATFORM_NET_H

#include "shrimpl/common.h"

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>

  typedef SOCKET sh_socket_t;
  #define SH_INVALID_SOCKET INVALID_SOCKET
  typedef int sh_socklen_t;

  typedef CRITICAL_SECTION sh_mutex_t;
  typedef CONDITION_VARIABLE sh_cond_t;
  typedef HANDLE sh_thread_t;
#else
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <poll.h>
  #include <pthread.h>
  #include <sys/socket.h>
  #include <sys/time.h>
  #include <unistd.h>

  typedef int sh_socket_t;
  #define SH_INVALID_SOCKET (-1)
  typedef socklen_t sh_socklen_t;

  typedef pthread_mutex_t sh_mutex_t;
  typedef pthread_cond_t sh_cond_t;
  typedef pthread_t sh_thread_t;
#endif

/* Networking lifecycle & socket helpers */
bool sh_net_init(void);
void sh_sock_close(sh_socket_t s);
void sh_sock_set_timeout(sh_socket_t s, int timeout_ms);
int sh_sock_poll_read(sh_socket_t s, int timeout_ms); /* >0 readable, 0 timeout, <0 error */
int sh_sock_send(sh_socket_t s, const void *buf, size_t len);
int sh_sock_recv(sh_socket_t s, void *buf, size_t len);

/* Synchronization primitives */
void sh_mutex_init(sh_mutex_t *m);
void sh_mutex_destroy(sh_mutex_t *m);
void sh_mutex_lock(sh_mutex_t *m);
void sh_mutex_unlock(sh_mutex_t *m);

void sh_cond_init(sh_cond_t *c);
void sh_cond_destroy(sh_cond_t *c);
void sh_cond_wait(sh_cond_t *c, sh_mutex_t *m);
void sh_cond_signal(sh_cond_t *c);
void sh_cond_broadcast(sh_cond_t *c);

/* Threads (2 MB stack on POSIX/musl for safety with nested VMs) */
typedef void *(*sh_thread_fn)(void *arg);
bool sh_thread_create(sh_thread_t *t, sh_thread_fn fn, void *arg);
void sh_thread_join(sh_thread_t t);

#endif /* SHRIMPL_PLATFORM_NET_H */
