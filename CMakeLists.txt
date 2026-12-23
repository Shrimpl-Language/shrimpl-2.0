cmake_minimum_required(VERSION 3.16)
project(shrimpl VERSION 2.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(MSVC)
  add_compile_options(/W4)
else()
  add_compile_options(-Wall -Wextra -Werror -Wno-unused-parameter)
  add_compile_definitions(_POSIX_C_SOURCE=200809L)
  if(APPLE)
    add_compile_definitions(_DARWIN_C_SOURCE)
  endif()
  if(MINGW)
    add_compile_definitions(__USE_MINGW_ANSI_STDIO=1)
  endif()
endif()

include_directories(include)

set(CORE_SRCS
  src/core/common.c
  src/core/platform.c
  src/core/diag.c
  src/core/json.c
  src/core/crypto.c
  src/core/csv.c
)

file(GLOB FRONTEND_SRCS "src/frontend/*.c")
file(GLOB VM_SRCS "src/vm/*.c")
file(GLOB RUNTIME_SRCS "src/runtime/*.c")
file(GLOB LSP_SRCS "src/lsp/*.c")
file(GLOB CLI_SRCS "src/cli/*.c")

# Zero-external-dependency Language Server (libc + libm only)
if(LSP_SRCS)
  add_executable(shrimpl-lsp ${CORE_SRCS} ${FRONTEND_SRCS} ${LSP_SRCS})
  if(NOT MSVC)
    target_link_libraries(shrimpl-lsp PRIVATE m)
  endif()
endif()

# Full Shrimpl 2.0 runtime + CLI
if(CLI_SRCS)
  find_package(SQLite3 REQUIRED)
  find_package(Threads REQUIRED)
  find_package(OpenSSL QUIET)

  add_executable(shrimpl ${CORE_SRCS} src/core/crypto_tls.c ${FRONTEND_SRCS} ${VM_SRCS} ${RUNTIME_SRCS} ${CLI_SRCS})
  target_link_libraries(shrimpl PRIVATE SQLite::SQLite3 Threads::Threads)
  if(NOT MSVC)
    target_link_libraries(shrimpl PRIVATE m)
  endif()
  if(APPLE)
    target_link_libraries(shrimpl PRIVATE "-framework Accelerate")
  endif()
  if(WIN32)
    target_link_libraries(shrimpl PRIVATE ws2_32)
  endif()
  if(OpenSSL_FOUND)
    target_compile_definitions(shrimpl PRIVATE SHRIMPL_HAVE_TLS=1)
    target_link_libraries(shrimpl PRIVATE OpenSSL::SSL OpenSSL::Crypto)
  endif()
endif()
