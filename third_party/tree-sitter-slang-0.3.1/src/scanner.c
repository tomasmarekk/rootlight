#include "tree_sitter/alloc.h"
#include "tree_sitter/parser.h"

#include <assert.h>
#include <string.h>
#include <wctype.h>

// The Rust guard owns callbacks through one synchronous native operation.
extern bool rootlight_slang_scanner_checkpoint(void);
extern void rootlight_slang_scanner_fail(uint32_t status);

enum TokenType { RAW_STRING_DELIMITER, RAW_STRING_CONTENT };

/// The spec limits delimiters to 16 chars
#define MAX_DELIMITER_LENGTH 16

typedef struct {
    uint8_t delimiter_length;
    wchar_t delimiter[MAX_DELIMITER_LENGTH];
} Scanner;

static inline bool advance(TSLexer *lexer) {
    if (!rootlight_slang_scanner_checkpoint()) {
        return false;
    }
    lexer->advance(lexer, false);
    return true;
}

static inline void reset(Scanner *scanner) {
    scanner->delimiter_length = 0;
    memset(scanner->delimiter, 0, sizeof scanner->delimiter);
}

/// Scan the raw string delimiter in R"delimiter(content)delimiter"
static bool scan_raw_string_delimiter(Scanner *scanner, TSLexer *lexer) {
    if (scanner->delimiter_length > 0) {
        // Closing delimiter: must exactly match the opening delimiter.
        // We already checked this when scanning content, but this is how we
        // know when to stop. We can't stop at ", because R"""hello""" is valid.
        for (int i = 0; i < scanner->delimiter_length; ++i) {
            if (lexer->lookahead != scanner->delimiter[i]) {
                return false;
            }
            if (!advance(lexer)) return false;
        }
        reset(scanner);
        return true;
    }

    // Opening delimiter: record the d-char-sequence up to (.
    // d-char is any basic character except parens, backslashes, and spaces.
    for (;;) {
        if (lexer->lookahead == '(') {
            return scanner->delimiter_length > 0;
        }
        if (lexer->eof(lexer)) {
            return false;
        }
        if (scanner->delimiter_length >= MAX_DELIMITER_LENGTH || lexer->lookahead < 0x21 ||
            lexer->lookahead > 0x7e || lexer->lookahead == ')' || lexer->lookahead == '\\') {
            rootlight_slang_scanner_fail(8);
            return false;
        }
        scanner->delimiter[scanner->delimiter_length++] = lexer->lookahead;
        if (!advance(lexer)) return false;
    }
}

/// Scan the raw string content in R"delimiter(content)delimiter"
static bool scan_raw_string_content(Scanner *scanner, TSLexer *lexer) {
    // The progress made through the delimiter since the last ')'.
    // The delimiter may not contain ')' so a single counter suffices.
    for (int delimiter_index = -1;;) {
        // If we hit EOF, consider the content to terminate there.
        // This forms an incomplete raw_string_literal, and models the code
        // well.
        if (lexer->eof(lexer)) {
            lexer->mark_end(lexer);
            return true;
        }

        if (delimiter_index >= 0) {
            if (delimiter_index == scanner->delimiter_length) {
                if (lexer->lookahead == '"') {
                    return true;
                }
                delimiter_index = -1;
            } else {
                if (lexer->lookahead == scanner->delimiter[delimiter_index]) {
                    delimiter_index += 1;
                } else {
                    delimiter_index = -1;
                }
            }
        }

        if (delimiter_index == -1 && lexer->lookahead == ')') {
            // The content doesn't include the )delimiter" part.
            // We must still scan through it, but exclude it from the token.
            lexer->mark_end(lexer);
            delimiter_index = 0;
        }

        if (!advance(lexer)) return false;
    }
}

void *tree_sitter_slang_external_scanner_create() {
    Scanner *scanner = (Scanner *)ts_calloc(1, sizeof(Scanner));
    if (scanner == NULL) {
        rootlight_slang_scanner_fail(1);
    }
    return scanner;
}

bool tree_sitter_slang_external_scanner_scan(void *payload, TSLexer *lexer, const bool *valid_symbols) {
    Scanner *scanner = (Scanner *)payload;
    if (scanner == NULL || lexer == NULL || valid_symbols == NULL) {
        rootlight_slang_scanner_fail(2);
        return false;
    }

    if (valid_symbols[RAW_STRING_DELIMITER] && valid_symbols[RAW_STRING_CONTENT]) {
        // we're in error recovery
        return false;
    }

    if (!rootlight_slang_scanner_checkpoint()) return false;

    // No skipping leading whitespace: raw-string grammar is space-sensitive.
    if (valid_symbols[RAW_STRING_DELIMITER]) {
        lexer->result_symbol = RAW_STRING_DELIMITER;
        return scan_raw_string_delimiter(scanner, lexer);
    }

    if (valid_symbols[RAW_STRING_CONTENT]) {
        lexer->result_symbol = RAW_STRING_CONTENT;
        return scan_raw_string_content(scanner, lexer);
    }

    return false;
}

unsigned tree_sitter_slang_external_scanner_serialize(void *payload, char *buffer) {
    static_assert(MAX_DELIMITER_LENGTH * sizeof(wchar_t) < TREE_SITTER_SERIALIZATION_BUFFER_SIZE,
                  "Serialized delimiter is too long!");
    Scanner *scanner = (Scanner *)payload;
    if (scanner == NULL || buffer == NULL) {
        rootlight_slang_scanner_fail(2);
        return 0;
    }
    if (scanner->delimiter_length > MAX_DELIMITER_LENGTH) {
        rootlight_slang_scanner_fail(2);
        reset(scanner);
        return 0;
    }
    size_t size = scanner->delimiter_length * sizeof(wchar_t);
    memcpy(buffer, scanner->delimiter, size);
    return (unsigned)size;
}

void tree_sitter_slang_external_scanner_deserialize(void *payload, const char *buffer, unsigned length) {
    Scanner *scanner = (Scanner *)payload;
    if (scanner == NULL) {
        rootlight_slang_scanner_fail(2);
        return;
    }
    // Refused frames must clear previously retained delimiter state.
    reset(scanner);
    if (length == 0) {
        return;
    }
    if (buffer == NULL || length > sizeof scanner->delimiter || length % sizeof(wchar_t) != 0) {
        rootlight_slang_scanner_fail(2);
        return;
    }
    wchar_t decoded[MAX_DELIMITER_LENGTH] = {0};
    memcpy(decoded, buffer, length);
    unsigned count = length / sizeof(wchar_t);
    for (unsigned i = 0; i < count; ++i) {
        if (decoded[i] < 0x21 || decoded[i] > 0x7e || decoded[i] == '(' || decoded[i] == ')' || decoded[i] == '\\') {
            rootlight_slang_scanner_fail(2);
            return;
        }
    }
    scanner->delimiter_length = (uint8_t)count;
    memcpy(scanner->delimiter, decoded, length);
}

void tree_sitter_slang_external_scanner_destroy(void *payload) {
    Scanner *scanner = (Scanner *)payload;
    ts_free(scanner);
}
