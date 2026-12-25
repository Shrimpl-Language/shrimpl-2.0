// SPDX-License-Identifier: LicenseRef-SFSDL-1.0
// Copyright (c) 2025-2026 Aisen D. Lopez-Ramos & BDT Apex Engineering

#include "shrimpl/ast.h"

#define ARENA_DEFAULT_CHUNK (64u * 1024u)

void sh_arena_init(ShAstArena *a) {
    a->head = NULL;
}

void *sh_arena_alloc(ShAstArena *a, size_t size) {
    if (size == 0) size = 8;
    size = (size + 7u) & ~(size_t)7u;
    if (!a->head || a->head->used + size > a->head->cap) {
        size_t cap = size > ARENA_DEFAULT_CHUNK ? size : ARENA_DEFAULT_CHUNK;
        ShArenaChunk *c = sh_malloc(sizeof(ShArenaChunk) + cap);
        c->next = a->head;
        c->cap = cap;
        c->used = 0;
        a->head = c;
    }
    void *ptr = a->head->data + a->head->used;
    memset(ptr, 0, size);
    a->head->used += size;
    return ptr;
}

char *sh_arena_strndup(ShAstArena *a, const char *s, size_t n) {
    char *p = sh_arena_alloc(a, n + 1);
    if (n > 0 && s) memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

char *sh_arena_strdup(ShAstArena *a, const char *s) {
    if (!s) return NULL;
    return sh_arena_strndup(a, s, strlen(s));
}

void sh_arena_free(ShAstArena *a) {
    ShArenaChunk *c = a->head;
    while (c) {
        ShArenaChunk *next = c->next;
        free(c);
        c = next;
    }
    a->head = NULL;
}
