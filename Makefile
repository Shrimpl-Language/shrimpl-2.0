CC ?= clang
CFLAGS_BASE := -std=c11 -Wall -Wextra -Werror -Wno-unused-parameter -Iinclude -D_POSIX_C_SOURCE=200809L -D_XOPEN_SOURCE=700 -D_DEFAULT_SOURCE -D_DARWIN_C_SOURCE
CFLAGS := $(CFLAGS_BASE) -O2
CFLAGS_SAN := $(CFLAGS_BASE) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer

UNAME_S := $(shell uname -s)

# Detect OpenSSL (optional via SHRIMPL_NO_TLS=1)
ifndef SHRIMPL_NO_TLS
  OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
  OPENSSL_LIBS := $(shell pkg-config --libs openssl 2>/dev/null)
  ifeq ($(OPENSSL_LIBS),)
    ifneq ($(wildcard /opt/homebrew/opt/openssl@3/include/openssl/ssl.h),)
      OPENSSL_CFLAGS := -I/opt/homebrew/opt/openssl@3/include
      OPENSSL_LIBS := -L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto
    endif
  endif
  ifneq ($(OPENSSL_LIBS),)
    TLS_FLAGS := -DSHRIMPL_HAVE_TLS=1 $(OPENSSL_CFLAGS)
    TLS_LIBS := $(OPENSSL_LIBS)
  endif
endif

RUNTIME_LIBS := -lsqlite3 -lpthread -lm $(TLS_LIBS)
ifeq ($(UNAME_S),Darwin)
  RUNTIME_LIBS += -framework Accelerate
endif
LSP_LIBS := -lm

CORE_SRCS := \
	src/core/common.c \
	src/core/platform.c \
	src/core/diag.c \
	src/core/json.c \
	src/core/crypto.c \
	src/core/csv.c

CORE_TLS_SRCS := \
	src/core/crypto_tls.c

FRONTEND_SRCS := $(wildcard src/frontend/*.c)
VM_SRCS := $(wildcard src/vm/*.c)
RUNTIME_SRCS := $(wildcard src/runtime/*.c)
LSP_SRCS := $(wildcard src/lsp/*.c)
CLI_SRCS := $(wildcard src/cli/*.c)

BIN_DIR := bin
OBJ_DIR := build

.PHONY: all lsp lsp-macos-universal test test-san fuzz-smoke clean

all: $(BIN_DIR)/shrimpl $(BIN_DIR)/shrimpl-lsp $(OBJ_DIR)/libshrimpl_rt.a

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

RT_LIB_SRCS := $(CORE_SRCS) $(CORE_TLS_SRCS) $(FRONTEND_SRCS) $(VM_SRCS) $(RUNTIME_SRCS)
RT_LIB_OBJS := $(patsubst src/%.c,$(OBJ_DIR)/rt/%.o,$(RT_LIB_SRCS))

$(OBJ_DIR)/rt/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(TLS_FLAGS) -c $< -o $@

$(OBJ_DIR)/libshrimpl_rt.a: $(RT_LIB_OBJS)
	ar rcs $@ $^

$(BIN_DIR)/shrimpl: $(CORE_SRCS) $(CORE_TLS_SRCS) $(FRONTEND_SRCS) $(VM_SRCS) $(RUNTIME_SRCS) $(CLI_SRCS) | $(BIN_DIR)
	$(CC) $(CFLAGS) $(TLS_FLAGS) $^ -o $@ $(RUNTIME_LIBS)

lsp: $(BIN_DIR)/shrimpl-lsp

$(BIN_DIR)/shrimpl-lsp: $(CORE_SRCS) $(FRONTEND_SRCS) $(LSP_SRCS) | $(BIN_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(LSP_LIBS)

$(BIN_DIR)/shrimpl-lsp-san: $(CORE_SRCS) $(FRONTEND_SRCS) $(LSP_SRCS) | $(BIN_DIR)
	$(CC) $(CFLAGS_SAN) $^ -o $@ $(LSP_LIBS)

lsp-macos-universal: $(CORE_SRCS) $(FRONTEND_SRCS) $(LSP_SRCS) | $(BIN_DIR)
	$(CC) $(CFLAGS) -arch arm64 $^ -o $(BIN_DIR)/shrimpl-lsp-darwin-arm64 $(LSP_LIBS)
	$(CC) $(CFLAGS) -arch x86_64 $^ -o $(BIN_DIR)/shrimpl-lsp-darwin-x64 $(LSP_LIBS)

TEST_SRCS := tests/test_runner.c $(CORE_SRCS) $(CORE_TLS_SRCS) $(FRONTEND_SRCS) $(VM_SRCS) $(RUNTIME_SRCS)

$(BIN_DIR)/test_runner: $(TEST_SRCS) | $(BIN_DIR)
	$(CC) $(CFLAGS) -g $(TLS_FLAGS) $^ -o $@ $(RUNTIME_LIBS)

$(BIN_DIR)/test_runner_san: $(TEST_SRCS) | $(BIN_DIR)
	$(CC) $(CFLAGS_SAN) $(TLS_FLAGS) $^ -o $@ $(RUNTIME_LIBS)

FUZZ_SRCS := tests/fuzz_harness.c $(CORE_SRCS) $(CORE_TLS_SRCS) $(FRONTEND_SRCS) $(VM_SRCS) $(RUNTIME_SRCS)

$(BIN_DIR)/fuzz_smoke: $(FUZZ_SRCS) | $(BIN_DIR)
	$(CC) $(CFLAGS_SAN) $(TLS_FLAGS) $^ -o $@ $(RUNTIME_LIBS)

test: $(BIN_DIR)/test_runner
	./$(BIN_DIR)/test_runner

test-san: $(BIN_DIR)/test_runner_san
	./$(BIN_DIR)/test_runner_san

fuzz-smoke: $(BIN_DIR)/fuzz_smoke
	./$(BIN_DIR)/fuzz_smoke

clean:
	rm -rf $(BIN_DIR) $(OBJ_DIR)
