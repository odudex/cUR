// ESP-IDF smoke test: exercises malformed rejection, a src/types codec
// (bytes), and a multi-part fountain round-trip (forcing mbedTLS PSA SHA-256,
// CRC32, and XOR symbols to link and run on-target).

#include "esp_log.h"
#include "types/bytes_type.h"
#include "ur_decoder.h"
#include "ur_encoder.h"
#include "utils.h"
#include <string.h>

static const char *TAG = "cur_smoke";

void app_main(void) {
  ESP_LOGI(TAG, "cUR smoke test: starting");

  ur_decoder_t *dec = ur_decoder_new();
  if (!dec ||
      !ur_decoder_state_is_error(ur_decoder_receive_part(dec, "not-a-ur"))) {
    ESP_LOGE(TAG, "decoder failed malformed input check");
    ur_decoder_free(dec);
    return;
  }

  uint8_t payload[64];
  for (size_t i = 0; i < sizeof(payload); i++)
    payload[i] = (uint8_t)(i + 1);

  size_t cbor_len = 0;
  uint8_t *cbor = bytes_raw_to_cbor(payload, sizeof(payload), &cbor_len);
  if (!cbor) {
    ESP_LOGE(TAG, "bytes_raw_to_cbor failed");
    ur_decoder_free(dec);
    return;
  }

  ur_encoder_t *enc = ur_encoder_new("bytes", cbor, cbor_len, 20, 0, 10);
  if (!enc || ur_encoder_is_single_part(enc)) {
    ESP_LOGE(TAG, "ur_encoder_new failed to create multi-part encoder");
    ur_encoder_free(enc);
    ur_wipe_and_free(cbor, cbor_len);
    ur_decoder_free(dec);
    return;
  }

  // Skip the first pure fragment so a fountain part (and PSA SHA-256) runs.
  ur_decoder_state_t state = UR_DECODER_PROCESSING;
  for (int i = 0; i < 32 && !ur_decoder_state_is_terminal(state); i++) {
    char *part = NULL;
    if (!ur_encoder_next_part(enc, &part) || !part) {
      ESP_LOGE(TAG, "ur_encoder_next_part failed");
      break;
    }
    if (i != 0)
      state = ur_decoder_receive_part(dec, part);
    ur_wipe_and_free_str(part);
  }
  ur_encoder_free(enc);
  ur_wipe_and_free(cbor, cbor_len);

  ur_result_t *res =
      (state == UR_DECODER_OK) ? ur_decoder_get_result(dec) : NULL;
  bytes_data_t *decoded =
      res ? bytes_from_cbor(res->cbor_data, res->cbor_len) : NULL;
  size_t out_len = 0;
  const uint8_t *out = decoded ? bytes_get_data(decoded, &out_len) : NULL;
  bool ok = out && out_len == sizeof(payload) &&
            memcmp(out, payload, sizeof(payload)) == 0;
  bytes_free(decoded);
  ur_decoder_free(dec);

  ESP_LOGI(TAG, "cUR smoke test: %s", ok ? "PASS" : "FAIL");
}
