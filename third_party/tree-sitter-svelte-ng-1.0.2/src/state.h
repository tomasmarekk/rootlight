/* Rootlight snapshots retain the complete Svelte tag stack or refuse admission.
 * The private versioned frame never truncates names or manufactures tag context.
 */
#ifndef ROOTLIGHT_SVELTE_STATE_H
#define ROOTLIGHT_SVELTE_STATE_H

#define SVELTE_STATE_HEADER 3u
#define SVELTE_MAX_NAME_BYTES (TREE_SITTER_SERIALIZATION_BUFFER_SIZE - SVELTE_STATE_HEADER - 3u)

typedef struct {
    Array(Tag) tags;
    unsigned serialized_bytes;
} Scanner;

static unsigned tag_size(const Tag *tag) {
    return 1u + (tag->type == CUSTOM ? 2u + tag->custom_tag_name.size : 0u);
}

static unsigned read_u16(const char *buffer) {
    return (uint8_t)buffer[0] | ((unsigned)(uint8_t)buffer[1] << 8);
}

static void write_u16(char *buffer, unsigned value) {
    buffer[0] = (char)(value & 255u);
    buffer[1] = (char)((value >> 8) & 255u);
}

/* Admission consumes the tag on both paths, before it can alter scanner state. */
static bool push_tag(Scanner *scanner, Tag tag) {
    unsigned bytes = tag_size(&tag);
    if (bytes > TREE_SITTER_SERIALIZATION_BUFFER_SIZE - scanner->serialized_bytes) {
        tag_free(&tag);
        return false;
    }
    array_push(&scanner->tags, tag);
    scanner->serialized_bytes += bytes;
    return true;
}

static unsigned serialize(Scanner *scanner, char *buffer) {
    buffer[0] = 1;
    write_u16(buffer + 1, scanner->tags.size);
    unsigned position = SVELTE_STATE_HEADER;
    for (unsigned i = 0; i < scanner->tags.size; i++) {
        const Tag *tag = &scanner->tags.contents[i];
        buffer[position++] = (char)tag->type;
        if (tag->type == CUSTOM) {
            unsigned bytes = tag->custom_tag_name.size;
            write_u16(buffer + position, bytes);
            position += 2;
            memcpy(buffer + position, tag->custom_tag_name.contents, bytes);
            position += bytes;
        }
    }
    return position;
}

static void deserialize(Scanner *scanner, const char *buffer, unsigned length) {
    for (unsigned i = 0; i < scanner->tags.size; i++) tag_free(&scanner->tags.contents[i]);
    array_clear(&scanner->tags);
    scanner->serialized_bytes = SVELTE_STATE_HEADER;
    if (!buffer || length < SVELTE_STATE_HEADER || length > TREE_SITTER_SERIALIZATION_BUFFER_SIZE || buffer[0] != 1) return;
    unsigned count = read_u16(buffer + 1);
    unsigned position = SVELTE_STATE_HEADER;
    /* Validate the entire frame before allocating or publishing any tag. */
    for (unsigned i = 0; i < count; i++) {
        if (position >= length) return;
        unsigned type = (uint8_t)buffer[position++];
        if (type >= END_ || type == END_OF_VOID_TAGS) return;
        if (type == CUSTOM) {
            if (length - position < 2) return;
            unsigned bytes = read_u16(buffer + position);
            position += 2;
            if (bytes == 0 || bytes > SVELTE_MAX_NAME_BYTES || bytes > length - position) return;
            position += bytes;
        }
    }
    if (position != length) return;
    array_reserve(&scanner->tags, count);
    position = SVELTE_STATE_HEADER;
    for (unsigned i = 0; i < count; i++) {
        Tag tag = tag_new();
        tag.type = (TagType)(uint8_t)buffer[position++];
        if (tag.type == CUSTOM) {
            unsigned bytes = read_u16(buffer + position);
            position += 2;
            array_reserve(&tag.custom_tag_name, bytes);
            memcpy(tag.custom_tag_name.contents, buffer + position, bytes);
            tag.custom_tag_name.size = bytes;
            position += bytes;
        }
        array_push(&scanner->tags, tag);
    }
    scanner->serialized_bytes = length;
}

#endif
