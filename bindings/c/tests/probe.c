/* Header, group isolation and handle lifetime checks on an invented two-group fixture. */
#include "vault.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#endif

static void cleared(const uint8_t *bytes, size_t length) {
    for (size_t i = 0; i < length; ++i) {
        assert(bytes[i] == 0);
    }
}

static uint64_t open_group(const char *path, const char *file) {
    FILE *input;
#ifdef _WIN32
    assert(fopen_s(&input, file, "rb") == 0);
#else
    input = fopen(file, "rb");
#endif
    assert(input != NULL);
    uint8_t scope[VLT_SCOPE];
    assert(fread(scope, 1, sizeof(scope), input) == sizeof(scope));
    assert(fgetc(input) == EOF && fclose(input) == 0);
    size_t length = strlen(path);
    assert(length > 0 && length <= VLT_MAX_PATH);
    uint8_t password[] = "synthetic password";
    uint64_t handle = 0;
    assert(vlt_open((const uint8_t *)path, (uint32_t)length, scope, password,
                    sizeof(password) - 1, &handle) == VLT_OK);
    cleared(password, sizeof(password));
    assert(handle != 0);
    return handle;
}

static int32_t find(uint64_t handle, const char *term, uint8_t out[VLT_SELECTION]) {
    const uint8_t label[] = "Password";
    memset(out, 0xff, VLT_SELECTION);
    return vlt_find(handle, (const uint8_t *)term, (uint32_t)strlen(term),
                    label, sizeof(label) - 1, out);
}

/* The driver runs in the fixture directory and supplies the absolute store path. */
static int probe(const char *store) {
    assert(vlt_abi_version() == 1);
    uint64_t first = open_group(store, "scope.bin");
    uint64_t second = open_group(store, "other.bin");
    assert(first != second);
    uint8_t selected[VLT_SELECTION], other[VLT_SELECTION], draft[VLT_SELECTION];
    assert(find(first, "Separate login", selected) == VLT_MISSING);
    cleared(selected, sizeof(selected));
    assert(find(first, "Duplicate", selected) == VLT_AMBIGUOUS);
    cleared(selected, sizeof(selected));
    assert(find(first, "Demo login", selected) == VLT_OK);
    assert(find(second, "Separate login", other) == VLT_OK);

    uint8_t output[9];
    uint32_t count = UINT32_MAX;
    memset(output, 0xff, sizeof(output));
    assert(vlt_read(second, selected, output, sizeof(output), &count) == VLT_STALE);
    assert(count == 0);
    cleared(output, sizeof(output));
    assert(vlt_read(first, selected, NULL, 0, &count) == VLT_SMALL && count == 4);
    uint8_t value[] = {1, 2, 3};
    assert(vlt_edit(first, selected, value, sizeof(value), draft) == VLT_OK);
    cleared(value, sizeof(value));
    assert(vlt_lock(first) == VLT_OK);
    assert(vlt_lock(first) == VLT_LOCKED);
    memset(value, 0xff, sizeof(value));
    assert(vlt_edit(first, selected, value, sizeof(value), draft) == VLT_LOCKED);
    cleared(value, sizeof(value));
    cleared(draft, sizeof(draft));
    assert(vlt_read(second, other, output, sizeof(output), &count) == VLT_OK);
    assert(count == 4);
    cleared(output + count, sizeof(output) - count);
    assert(vlt_lock(second) == VLT_OK);
    assert(vlt_clear(output, sizeof(output)) == VLT_OK);
    cleared(output, sizeof(output));

    uint64_t reopened = open_group(store, "scope.bin");
    assert(reopened != first && reopened != second);
    assert(vlt_read(reopened, selected, output, sizeof(output), &count) == VLT_OK);
    const uint8_t original[] = {65, 0, 66, 255};
    assert(count == sizeof(original) && !memcmp(output, original, count));
    assert(vlt_clear(output, sizeof(output)) == VLT_OK);
    assert(vlt_lock(reopened) == VLT_OK);
    puts("Synthetic C header and isolation checks passed.");
    return 0;
}

#ifdef _WIN32
int wmain(int argc, wchar_t **argv) {
    assert(argc == 2);
    char store[VLT_MAX_PATH + 1];
    assert(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[1], -1,
                               store, sizeof(store), NULL, NULL) > 0);
    return probe(store);
}
#else
int main(int argc, char **argv) {
    assert(argc == 2);
    return probe(argv[1]);
}
#endif
