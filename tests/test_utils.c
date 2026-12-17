#define _POSIX_C_SOURCE 200809L
#include "test_utils.h"
#include "bytewords.h"
#include "types/output.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

static bool append_str(char ***items, size_t *count, size_t *capacity,
                       char *str) {
  if (!str)
    return false;
  if (*count == *capacity) {
    size_t new_cap = *capacity ? *capacity * 2 : 16;
    char **grown = realloc(*items, new_cap * sizeof(char *));
    if (!grown) {
      free(str);
      return false;
    }
    *items = grown;
    *capacity = new_cap;
  }
  (*items)[(*count)++] = str;
  return true;
}

void free_lines(char **lines, size_t count) {
  if (!lines)
    return;
  for (size_t i = 0; i < count; i++)
    free(lines[i]);
  free(lines);
}

void free_fragments(char **fragments, int count) {
  if (count < 0)
    count = 0;
  free_lines(fragments, (size_t)count);
}

char **read_lines_from_file(const char *filepath, size_t *count) {
  *count = 0;
  FILE *file = fopen(filepath, "r");
  if (!file) {
    fprintf(stderr, "Failed to open file: %s\n", filepath);
    return NULL;
  }

  char **lines = NULL;
  size_t capacity = 0;
  char *line = NULL;
  size_t line_cap = 0;
  ssize_t nread;
  bool ok = true;

  while ((nread = getline(&line, &line_cap, file)) >= 0) {
    while (nread > 0 && (line[nread - 1] == '\n' || line[nread - 1] == '\r'))
      line[--nread] = '\0';
    if (nread == 0)
      continue;
    if (!append_str(&lines, count, &capacity, strdup(line))) {
      ok = false;
      break;
    }
  }
  if (ferror(file))
    ok = false;

  free(line);
  fclose(file);
  if (!ok) {
    free_lines(lines, *count);
    *count = 0;
    return NULL;
  }
  return lines;
}

char **read_fragments_from_file(const char *filepath, int *count) {
  *count = 0;
  FILE *file = fopen(filepath, "r");
  if (!file) {
    fprintf(stderr, "Failed to open file: %s\n", filepath);
    return NULL;
  }

  char **fragments = NULL;
  size_t frag_count = 0;
  size_t capacity = 0;
  char *line = NULL;
  size_t line_cap = 0;
  ssize_t nread;
  bool ok = true;

  while ((nread = getline(&line, &line_cap, file)) >= 0) {
    while (nread > 0 && (line[nread - 1] == '\n' || line[nread - 1] == '\r'))
      line[--nread] = '\0';
    if (nread == 0)
      continue;

    char *start = NULL;
    for (char *pos = line; *pos; pos++) {
      if ((pos[0] == 'u' || pos[0] == 'U') &&
          (pos[1] == 'r' || pos[1] == 'R') && pos[2] == ':') {
        start = pos;
        break;
      }
    }
    if (!start)
      continue;

    char *end = start;
    while (*end && *end != '"' && *end != ',' && *end != '\r' && *end != '\n')
      end++;
    size_t len = (size_t)(end - start);
    if (len == 0)
      continue;

    char *copy = malloc(len + 1);
    if (copy) {
      memcpy(copy, start, len);
      copy[len] = '\0';
    }
    if (!append_str(&fragments, &frag_count, &capacity, copy)) {
      ok = false;
      break;
    }
  }
  if (ferror(file))
    ok = false;

  free(line);
  fclose(file);
  if (!ok) {
    free_lines(fragments, frag_count);
    return NULL;
  }
  *count = (int)frag_count;
  return fragments;
}

uint8_t *read_binary_file(const char *filepath, size_t *out_len) {
  FILE *file = fopen(filepath, "rb");
  if (!file)
    return NULL;

  if (fseek(file, 0, SEEK_END) != 0) {
    fclose(file);
    return NULL;
  }
  long file_size = ftell(file);
  if (file_size <= 0 || fseek(file, 0, SEEK_SET) != 0) {
    fclose(file);
    return NULL;
  }

  uint8_t *bytes = malloc((size_t)file_size);
  if (!bytes) {
    fclose(file);
    return NULL;
  }

  size_t read_size = fread(bytes, 1, (size_t)file_size, file);
  fclose(file);
  if (read_size != (size_t)file_size) {
    free(bytes);
    return NULL;
  }

  *out_len = (size_t)file_size;
  return bytes;
}

char *read_text_file_first_line(const char *filepath) {
  FILE *file = fopen(filepath, "r");
  if (!file)
    return NULL;

  char *line = NULL;
  size_t cap = 0;
  ssize_t nread = getline(&line, &cap, file);
  fclose(file);
  if (nread < 0) {
    free(line);
    return NULL;
  }
  while (nread > 0 && (line[nread - 1] == '\n' || line[nread - 1] == '\r'))
    line[--nread] = '\0';
  return line;
}

bool replace_suffix(const char *path, const char *old_suffix,
                    const char *new_suffix, char *out, size_t out_size) {
  size_t path_len = strlen(path);
  size_t old_len = strlen(old_suffix);
  if (path_len < old_len ||
      strcmp(path + path_len - old_len, old_suffix) != 0) {
    fprintf(stderr, "FAIL: '%s' does not end with '%s'\n", path, old_suffix);
    return false;
  }
  size_t stem_len = path_len - old_len;
  int n = snprintf(out, out_size, "%.*s%s", (int)stem_len, path, new_suffix);
  if (n < 0 || (size_t)n >= out_size) {
    fprintf(stderr, "FAIL: output path too long for '%s'\n", path);
    return false;
  }
  return true;
}

bool assert_bytes_equal(const uint8_t *expected, size_t expected_len,
                        const uint8_t *actual, size_t actual_len,
                        const char *label) {
  const char *tag = label ? label : "bytes";
  if (expected_len != actual_len) {
    fprintf(stderr, "FAIL: %s length mismatch (expected %zu, got %zu)\n", tag,
            expected_len, actual_len);
    return false;
  }
  if (expected_len > 0 && memcmp(expected, actual, expected_len) != 0) {
    for (size_t i = 0; i < expected_len; i++) {
      if (expected[i] != actual[i]) {
        fprintf(stderr,
                "FAIL: %s first diff @byte %zu: expected 0x%02x, got 0x%02x\n",
                tag, i, expected[i], actual[i]);
        break;
      }
    }
    return false;
  }
  return true;
}

bool buf_contains(const uint8_t *hay, size_t hay_len, const uint8_t *needle,
                  size_t needle_len) {
  if (!hay || !needle || needle_len == 0 || hay_len < needle_len)
    return false;
  for (size_t i = 0; i <= hay_len - needle_len; i++) {
    if (memcmp(hay + i, needle, needle_len) == 0)
      return true;
  }
  return false;
}

ur_decoder_t *ur_decode_file_fragments(const char *filepath,
                                       const char *expected_type) {
  int count = 0;
  char **fragments = read_fragments_from_file(filepath, &count);
  if (!fragments || count == 0) {
    fprintf(stderr, "FAIL: no fragments in %s\n", filepath);
    free_fragments(fragments, count);
    return NULL;
  }

  ur_decoder_t *dec = ur_decoder_new();
  if (!dec) {
    fprintf(stderr, "FAIL: ur_decoder_new returned NULL\n");
    free_fragments(fragments, count);
    return NULL;
  }

  ur_decoder_state_t state = UR_DECODER_PROCESSING;
  for (int i = 0; i < count; i++) {
    state = ur_decoder_receive_part(dec, fragments[i]);
    if (ur_decoder_state_is_terminal(state))
      break;
  }
  free_fragments(fragments, count);

  if (state != UR_DECODER_OK) {
    fprintf(stderr, "FAIL: decode ended in state %d for %s\n", state, filepath);
    ur_decoder_free(dec);
    return NULL;
  }

  ur_result_t *res = ur_decoder_get_result(dec);
  if (!res || !res->cbor_data || res->cbor_len == 0) {
    fprintf(stderr, "FAIL: empty UR result for %s\n", filepath);
    ur_decoder_free(dec);
    return NULL;
  }
  if (expected_type && strcmp(res->type, expected_type) != 0) {
    fprintf(stderr, "FAIL: UR type mismatch (expected '%s', got '%s')\n",
            expected_type, res->type);
    ur_decoder_free(dec);
    return NULL;
  }
  return dec;
}

ur_decoder_state_t ur_feed_encoder(ur_decoder_t *dec, ur_encoder_t *enc,
                                   size_t max_parts) {
  ur_decoder_state_t state = ur_decoder_get_state(dec);
  for (size_t i = 0; i < max_parts && !ur_decoder_state_is_terminal(state);
       i++) {
    char *part = NULL;
    if (!ur_encoder_next_part(enc, &part))
      break;
    state = ur_decoder_receive_part(dec, part);
    ur_wipe_and_free_str(part);
  }
  return state;
}

ur_decoder_state_t ur_feed_one(const char *ur) {
  ur_decoder_t *d = ur_decoder_new();
  if (!d)
    return UR_DECODER_ERROR_MEMORY;
  ur_decoder_state_t s = ur_decoder_receive_part(d, ur);
  ur_decoder_free(d);
  return s;
}

bool ur_roundtrip_cbor(const char *type, const uint8_t *cbor, size_t cbor_len,
                       size_t max_fragment_len, uint8_t **out,
                       size_t *out_len) {
  if (out)
    *out = NULL;
  if (out_len)
    *out_len = 0;

  ur_encoder_t *enc =
      ur_encoder_new(type, cbor, cbor_len, max_fragment_len, 0, 10);
  ur_decoder_t *dec = ur_decoder_new();
  bool ok = false;
  if (!enc || !dec) {
    fprintf(stderr, "FAIL: failed to create encoder/decoder for %s\n", type);
    goto cleanup;
  }

  size_t max_parts = ur_encoder_seq_len(enc) * 2 + 10;
  ur_decoder_state_t state = ur_feed_encoder(dec, enc, max_parts);
  if (state != UR_DECODER_OK) {
    fprintf(stderr, "FAIL: roundtrip decode failed (state %d)\n", state);
    goto cleanup;
  }

  ur_result_t *res = ur_decoder_get_result(dec);
  if (!res || strcmp(res->type, type) != 0) {
    fprintf(stderr, "FAIL: roundtrip type mismatch (expected '%s', got '%s')\n",
            type, res ? res->type : "(NULL)");
    goto cleanup;
  }
  if (!assert_bytes_equal(cbor, cbor_len, res->cbor_data, res->cbor_len,
                          "roundtrip CBOR"))
    goto cleanup;

  if (out) {
    uint8_t *copy = malloc(res->cbor_len ? res->cbor_len : 1);
    if (!copy)
      goto cleanup;
    if (res->cbor_len > 0)
      memcpy(copy, res->cbor_data, res->cbor_len);
    *out = copy;
  }
  if (out_len)
    *out_len = res->cbor_len;
  ok = true;

cleanup:
  ur_decoder_free(dec);
  ur_encoder_free(enc);
  return ok;
}

char **ur_encode_parts(const char *type, const uint8_t *payload,
                       size_t payload_len, size_t max_fragment_len,
                       size_t count, size_t *seq_len_out) {
  ur_encoder_t *enc =
      ur_encoder_new(type, payload, payload_len, max_fragment_len, 0, 10);
  if (!enc)
    return NULL;
  if (seq_len_out)
    *seq_len_out = ur_encoder_seq_len(enc);

  char **parts = calloc(count ? count : 1, sizeof(char *));
  if (!parts) {
    ur_encoder_free(enc);
    return NULL;
  }
  for (size_t i = 0; i < count; i++) {
    if (!ur_encoder_next_part(enc, &parts[i])) {
      free_lines(parts, i);
      ur_encoder_free(enc);
      return NULL;
    }
  }
  ur_encoder_free(enc);
  return parts;
}

size_t test_cbor_put_uint(uint8_t *out, uint64_t value) {
  if (value < 24) {
    out[0] = (uint8_t)value;
    return 1;
  }
  int bytes = value <= 0xff          ? 1
              : value <= 0xffff      ? 2
              : value <= 0xffffffffu ? 4
                                     : 8;
  out[0] = (uint8_t)(bytes == 1 ? 24 : bytes == 2 ? 25 : bytes == 4 ? 26 : 27);
  for (int i = 0; i < bytes; i++)
    out[1 + i] = (uint8_t)(value >> (8 * (bytes - 1 - i)));
  return 1 + (size_t)bytes;
}

char *test_make_multipart_ur(uint32_t seq_num, size_t seq_len,
                             size_t message_len, uint32_t checksum,
                             const uint8_t *data, size_t fragment_len) {
  uint8_t *cbor = malloc(fragment_len + 64);
  if (!cbor)
    return NULL;
  size_t n = 0;
  cbor[n++] = 0x85; // array(5)
  n += test_cbor_put_uint(cbor + n, seq_num);
  n += test_cbor_put_uint(cbor + n, seq_len);
  n += test_cbor_put_uint(cbor + n, message_len);
  n += test_cbor_put_uint(cbor + n, checksum);
  size_t head = test_cbor_put_uint(cbor + n, fragment_len);
  cbor[n] |= 0x40;
  n += head;
  if (fragment_len > 0) {
    if (data)
      memcpy(cbor + n, data, fragment_len);
    else
      memset(cbor + n, 0, fragment_len);
    n += fragment_len;
  }

  char *bw = NULL;
  bool ok = bytewords_encode(cbor, n, &bw);
  free(cbor);
  if (!ok || !bw)
    return NULL;

  size_t out_len = strlen(bw) + 64;
  char *out = malloc(out_len);
  if (out)
    snprintf(out, out_len, "ur:bytes/%u-%zu/%s", seq_num, seq_len, bw);
  bytewords_free(bw);
  return out;
}

uint8_t *test_descriptor_to_cbor(const char *descriptor, size_t *out_len) {
  *out_len = 0;
  output_data_t *output = output_from_descriptor_string(descriptor);
  if (!output)
    return NULL;
  uint8_t *cbor = output_to_cbor(output, out_len);
  output_free(output);
  return cbor;
}

char *test_decode_and_render_output(const uint8_t *cbor, size_t len,
                                    bool include_checksum) {
  output_data_t *output = output_from_cbor(cbor, len);
  if (!output)
    return NULL;
  char *rendered = output_descriptor(output, include_checksum);
  output_free(output);
  return rendered;
}

uint8_t *test_build_account_cbor(const char *const *descriptors, size_t count,
                                 uint32_t mfp, size_t *out_len) {
  *out_len = 0;
  size_t cap = 64 + count * 256;
  uint8_t *buf = malloc(cap);
  if (!buf)
    return NULL;

  size_t n = 0;
  buf[n++] = 0xa2;
  buf[n++] = 0x01;
  buf[n++] = 0x1a;
  buf[n++] = (uint8_t)(mfp >> 24);
  buf[n++] = (uint8_t)(mfp >> 16);
  buf[n++] = (uint8_t)(mfp >> 8);
  buf[n++] = (uint8_t)mfp;
  buf[n++] = 0x02;
  size_t head = test_cbor_put_uint(buf + n, count);
  buf[n] |= 0x80;
  n += head;

  for (size_t i = 0; i < count; i++) {
    size_t len = 0;
    uint8_t *cbor = test_descriptor_to_cbor(descriptors[i], &len);
    if (!cbor) {
      free(buf);
      return NULL;
    }
    if (n + 3 + len > cap) {
      cap = (n + 3 + len) * 2;
      uint8_t *grown = realloc(buf, cap);
      if (!grown) {
        free(cbor);
        free(buf);
        return NULL;
      }
      buf = grown;
    }
    buf[n++] = 0xd9; // tag 308 (crypto-output)
    buf[n++] = 0x01;
    buf[n++] = 0x34;
    memcpy(buf + n, cbor, len);
    n += len;
    free(cbor);
  }
  *out_len = n;
  return buf;
}
