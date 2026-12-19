#ifndef SHRIMPL_LEXER_H
#define SHRIMPL_LEXER_H

#include "shrimpl/diag.h"
#include "shrimpl/token.h"

bool sh_lex(uint32_t file_id, const char *source, size_t len, ShTokenList *out, ShDiagList *diags);

#endif /* SHRIMPL_LEXER_H */
