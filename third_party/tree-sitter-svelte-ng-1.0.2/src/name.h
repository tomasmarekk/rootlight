/* Native scalar values become bounded UTF-8 names, never locale byte casts. */
#ifndef ROOTLIGHT_SVELTE_NAME_H
#define ROOTLIGHT_SVELTE_NAME_H

static bool append_name(String *name, int32_t codepoint) {
    if (codepoint <= 0 || codepoint > 0x10ffff || (codepoint >= 0xd800 && codepoint <= 0xdfff)) return false;
    uint32_t value = (uint32_t)codepoint;
    unsigned width = value < 0x80 ? 1 : value < 0x800 ? 2 : value < 0x10000 ? 3 : 4;
    if (name->size > SVELTE_MAX_NAME_BYTES - width) return false;
    if (width == 1) array_push(name, (char)value);
    else {
        array_push(name, (char)((width == 2 ? 0xc0 : width == 3 ? 0xe0 : 0xf0) | (value >> (6 * (width - 1)))));
        for (unsigned remaining = width - 1; remaining > 0; remaining--)
            array_push(name, (char)(0x80 | ((value >> (6 * (remaining - 1))) & 0x3f)));
    }
    return true;
}

static String scan_tag_name(TSLexer *lexer) {
    String name = array_new();
    while ((lexer->lookahead >= 'a' && lexer->lookahead <= 'z') ||
           (lexer->lookahead >= 'A' && lexer->lookahead <= 'Z') ||
           (lexer->lookahead >= '0' && lexer->lookahead <= '9') ||
           lexer->lookahead >= 0x80 || lexer->lookahead == '-' ||
           lexer->lookahead == ':' || lexer->lookahead == '.') {
        if (!append_name(&name, lexer->lookahead)) {
            array_delete(&name);
            return (String)array_new();
        }
        advance(lexer);
    }
    return name;
}

#endif
