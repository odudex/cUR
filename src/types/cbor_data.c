#include "cbor_data.h"
#include <stdlib.h>
#include <string.h>

// CBOR value creation functions
cbor_value_t *cbor_value_new_unsigned_int(uint64_t val) {
  cbor_value_t *v = safe_malloc(sizeof(cbor_value_t));
  if (!v)
    return NULL;

  v->type = CBOR_TYPE_UNSIGNED_INT;
  v->value.uint_val = val;
  return v;
}

cbor_value_t *cbor_value_new_bytes(const uint8_t *data, size_t len) {
  cbor_value_t *v = safe_malloc(sizeof(cbor_value_t));
  if (!v)
    return NULL;

  v->type = CBOR_TYPE_BYTES;

  if (len > 0 && data != NULL) {
    v->value.bytes_val.data = safe_malloc_uninit(len);
    if (!v->value.bytes_val.data) {
      free(v);
      return NULL;
    }
    memcpy(v->value.bytes_val.data, data, len);
    v->value.bytes_val.len = len;
  } else {
    v->value.bytes_val.data = NULL;
    v->value.bytes_val.len = 0;
  }

  return v;
}

cbor_value_t *cbor_value_new_string_owned(char *str) {
  if (!str)
    return NULL;

  cbor_value_t *v = safe_malloc(sizeof(cbor_value_t));
  if (!v)
    return NULL;

  v->type = CBOR_TYPE_STRING;
  v->value.string_val = str;
  return v;
}

cbor_value_t *cbor_value_new_string(const char *str) {
  if (!str)
    return NULL;

  char *copy = safe_strdup(str);
  if (!copy)
    return NULL;

  cbor_value_t *v = cbor_value_new_string_owned(copy);
  if (!v) {
    ur_memzero(copy, strlen(copy));
    free(copy);
    return NULL;
  }
  return v;
}

cbor_value_t *cbor_value_new_array(void) {
  cbor_value_t *v = safe_malloc(sizeof(cbor_value_t));
  if (!v)
    return NULL;

  v->type = CBOR_TYPE_ARRAY;
  v->value.array_val.items = NULL;
  v->value.array_val.count = 0;
  v->value.array_val.capacity = 0;
  return v;
}

cbor_value_t *cbor_value_new_map(void) {
  cbor_value_t *v = safe_malloc(sizeof(cbor_value_t));
  if (!v)
    return NULL;

  v->type = CBOR_TYPE_MAP;
  v->value.map_val.keys = NULL;
  v->value.map_val.values = NULL;
  v->value.map_val.count = 0;
  v->value.map_val.capacity = 0;
  return v;
}

cbor_value_t *cbor_value_new_tag(uint64_t tag, cbor_value_t *content) {
  if (!content)
    return NULL;

  cbor_value_t *v = safe_malloc(sizeof(cbor_value_t));
  if (!v)
    return NULL;

  v->type = CBOR_TYPE_TAG;
  v->value.tag_val.tag = tag;
  v->value.tag_val.content = content;
  return v;
}

cbor_value_t *cbor_value_new_bool(bool val) {
  cbor_value_t *v = safe_malloc(sizeof(cbor_value_t));
  if (!v)
    return NULL;

  v->type = CBOR_TYPE_BOOL;
  v->value.bool_val = val;
  return v;
}

// Deep structural equality over all CBOR value types, used for map key lookup
// and duplicate-key rejection (bounded depth prevents pathological recursion).
static bool cbor_value_equal_depth(const cbor_value_t *a, const cbor_value_t *b,
                                   unsigned depth) {
  if (a == b)
    return true;
  if (!a || !b || a->type != b->type || depth > 32)
    return false;

  switch (a->type) {
  case CBOR_TYPE_UNSIGNED_INT:
    return a->value.uint_val == b->value.uint_val;
  case CBOR_TYPE_BYTES:
    return a->value.bytes_val.len == b->value.bytes_val.len &&
           (a->value.bytes_val.len == 0 ||
            memcmp(a->value.bytes_val.data, b->value.bytes_val.data,
                   a->value.bytes_val.len) == 0);
  case CBOR_TYPE_STRING:
    return strcmp(a->value.string_val, b->value.string_val) == 0;
  case CBOR_TYPE_BOOL:
    return a->value.bool_val == b->value.bool_val;
  case CBOR_TYPE_TAG:
    return a->value.tag_val.tag == b->value.tag_val.tag &&
           cbor_value_equal_depth(a->value.tag_val.content,
                                  b->value.tag_val.content, depth + 1);
  case CBOR_TYPE_ARRAY:
    if (a->value.array_val.count != b->value.array_val.count)
      return false;
    for (size_t i = 0; i < a->value.array_val.count; i++) {
      if (!cbor_value_equal_depth(a->value.array_val.items[i],
                                  b->value.array_val.items[i], depth + 1))
        return false;
    }
    return true;
  case CBOR_TYPE_MAP:
    // Maps are unordered, so each entry of a is looked up in b by key rather
    // than by position. No map repeats a key (decode_map() and cbor_map_set()
    // see to that), so equal counts with every entry of a present in b means
    // the two hold the same entries.
    if (a->value.map_val.count != b->value.map_val.count)
      return false;
    for (size_t i = 0; i < a->value.map_val.count; i++) {
      size_t j = 0;
      while (j < b->value.map_val.count &&
             !cbor_value_equal_depth(a->value.map_val.keys[i],
                                     b->value.map_val.keys[j], depth + 1))
        j++;
      if (j == b->value.map_val.count ||
          !cbor_value_equal_depth(a->value.map_val.values[i],
                                  b->value.map_val.values[j], depth + 1))
        return false;
    }
    return true;
  default:
    return false;
  }
}

// CBOR value manipulation
bool cbor_array_append(cbor_value_t *array, cbor_value_t *item) {
  if (!array || array->type != CBOR_TYPE_ARRAY || !item)
    return false;

  if (array->value.array_val.count >= array->value.array_val.capacity) {
    size_t cap = array->value.array_val.capacity;
    size_t new_capacity = cap == 0 ? 4 : cap * 2;
    if (new_capacity <= cap || new_capacity > SIZE_MAX / sizeof(cbor_value_t *))
      return false;
    cbor_value_t **new_items = safe_realloc(
        array->value.array_val.items, new_capacity * sizeof(cbor_value_t *));
    if (!new_items)
      return false;
    array->value.array_val.items = new_items;
    array->value.array_val.capacity = new_capacity;
  }

  array->value.array_val.items[array->value.array_val.count++] = item;
  return true;
}

bool cbor_map_append(cbor_value_t *map, cbor_value_t *key,
                     cbor_value_t *value) {
  if (!map || map->type != CBOR_TYPE_MAP || !key || !value)
    return false;

  // Grow geometrically when needed. Commit each realloc to the struct
  // immediately so a later failure never leaves a dangling pointer.
  if (map->value.map_val.count >= map->value.map_val.capacity) {
    size_t cap = map->value.map_val.capacity;
    size_t new_capacity = cap == 0 ? 4 : cap * 2;
    if (new_capacity <= cap || new_capacity > SIZE_MAX / sizeof(cbor_value_t *))
      return false;

    cbor_value_t **new_keys = safe_realloc(
        map->value.map_val.keys, new_capacity * sizeof(cbor_value_t *));
    if (!new_keys)
      return false;
    map->value.map_val.keys = new_keys;

    cbor_value_t **new_values = safe_realloc(
        map->value.map_val.values, new_capacity * sizeof(cbor_value_t *));
    if (!new_values)
      return false;
    map->value.map_val.values = new_values;
    map->value.map_val.capacity = new_capacity;
  }

  size_t idx = map->value.map_val.count++;
  map->value.map_val.keys[idx] = key;
  map->value.map_val.values[idx] = value;
  return true;
}

bool cbor_map_set(cbor_value_t *map, cbor_value_t *key, cbor_value_t *value) {
  if (!map || map->type != CBOR_TYPE_MAP || !key || !value)
    return false;

  // Check if key already exists (any CBOR key type).
  for (size_t i = 0; i < map->value.map_val.count; i++) {
    if (cbor_value_equal_depth(map->value.map_val.keys[i], key, 0)) {
      cbor_value_free(map->value.map_val.values[i]);
      map->value.map_val.values[i] = value;
      cbor_value_free(key);
      return true;
    }
  }

  return cbor_map_append(map, key, value);
}

cbor_value_t *cbor_map_get(cbor_value_t *map, cbor_value_t *key) {
  if (!map || map->type != CBOR_TYPE_MAP || !key)
    return NULL;

  for (size_t i = 0; i < map->value.map_val.count; i++) {
    if (cbor_value_equal_depth(map->value.map_val.keys[i], key, 0)) {
      return map->value.map_val.values[i];
    }
  }

  return NULL;
}

cbor_value_t *cbor_map_get_int(cbor_value_t *map, int64_t key) {
  if (key < 0)
    return NULL; // Negative keys not used

  // A stack key, not a heap one: an allocation failure here would read as
  // "key absent", and callers treat an absent optional field (an origin path,
  // a network) as a different, still valid, value.
  cbor_value_t key_val = {.type = CBOR_TYPE_UNSIGNED_INT,
                          .value.uint_val = (uint64_t)key};
  return cbor_map_get(map, &key_val);
}

// CBOR value accessors
cbor_type_t cbor_value_get_type(cbor_value_t *val) {
  if (!val)
    return CBOR_TYPE_UNSIGNED_INT; // Safe default
  return val->type;
}

uint64_t cbor_value_get_uint(cbor_value_t *val) {
  if (!val || val->type != CBOR_TYPE_UNSIGNED_INT)
    return 0;
  return val->value.uint_val;
}

const uint8_t *cbor_value_get_bytes(cbor_value_t *val, size_t *out_len) {
  if (!val || val->type != CBOR_TYPE_BYTES || !out_len)
    return NULL;
  *out_len = val->value.bytes_val.len;
  return val->value.bytes_val.data;
}

const char *cbor_value_get_string(cbor_value_t *val) {
  if (!val || val->type != CBOR_TYPE_STRING)
    return NULL;
  return val->value.string_val;
}

size_t cbor_value_get_array_size(cbor_value_t *val) {
  if (!val || val->type != CBOR_TYPE_ARRAY)
    return 0;
  return val->value.array_val.count;
}

cbor_value_t *cbor_value_get_array_item(cbor_value_t *val, size_t index) {
  if (!val || val->type != CBOR_TYPE_ARRAY ||
      index >= val->value.array_val.count) {
    return NULL;
  }
  return val->value.array_val.items[index];
}

bool cbor_value_get_bool(cbor_value_t *val) {
  if (!val || val->type != CBOR_TYPE_BOOL)
    return false;
  return val->value.bool_val;
}

uint64_t cbor_value_get_tag(cbor_value_t *val) {
  if (!val || val->type != CBOR_TYPE_TAG)
    return 0;
  return val->value.tag_val.tag;
}

cbor_value_t *cbor_value_get_tag_content(cbor_value_t *val) {
  if (!val || val->type != CBOR_TYPE_TAG)
    return NULL;
  return val->value.tag_val.content;
}

// CBOR value cleanup
void cbor_value_free(cbor_value_t *val) {
  if (!val)
    return;

  switch (val->type) {
  case CBOR_TYPE_BYTES:
    ur_memzero(val->value.bytes_val.data, val->value.bytes_val.len);
    free(val->value.bytes_val.data);
    break;
  case CBOR_TYPE_STRING:
    if (val->value.string_val) {
      ur_memzero(val->value.string_val, strlen(val->value.string_val));
      free(val->value.string_val);
    }
    break;
  case CBOR_TYPE_ARRAY:
    for (size_t i = 0; i < val->value.array_val.count; i++) {
      cbor_value_free(val->value.array_val.items[i]);
    }
    free(val->value.array_val.items);
    break;
  case CBOR_TYPE_MAP:
    for (size_t i = 0; i < val->value.map_val.count; i++) {
      cbor_value_free(val->value.map_val.keys[i]);
      cbor_value_free(val->value.map_val.values[i]);
    }
    free(val->value.map_val.keys);
    free(val->value.map_val.values);
    break;
  case CBOR_TYPE_TAG:
    cbor_value_free(val->value.tag_val.content);
    break;
  default:
    break;
  }

  free(val);
}
