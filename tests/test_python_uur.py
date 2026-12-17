"""Tests for the CPython `uUR` native binding and MicroPython surface parity."""

from __future__ import annotations

import gc
import pathlib
import re
import unittest
import weakref

import uUR

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
TEST_CASES = REPO_ROOT / "tests" / "test_cases"
BYTES_RAW_MAX_LEN = 1024 * 1024 - 5


def _read_fragments(path: pathlib.Path) -> list[str]:
    parts: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        m = re.search(r"ur:[^\",\r\n]+", raw, re.IGNORECASE)
        if m:
            parts.append(m.group(0))
    return parts


def _decode_all(parts: list[str]) -> uUR.UR:
    dec = uUR.URDecoder()
    state = uUR.DECODER_PROCESSING
    for part in parts:
        state = dec.receive_part(part)
        if state == uUR.DECODER_OK:
            break
    if state != uUR.DECODER_OK:
        raise AssertionError(f"decode ended in state {state}")
    res = dec.result
    assert res is not None
    return res


class TestUR(unittest.TestCase):
    def test_construct_and_accessors(self) -> None:
        cbor = b"\x44\xde\xad\xbe\xef"
        for buf in (cbor, bytearray(cbor), memoryview(cbor)):
            u = uUR.UR("bytes", buf)
            self.assertEqual(u.type, "bytes")
            self.assertIsInstance(u.cbor, bytes)
            self.assertEqual(u.cbor, cbor)
            self.assertEqual(repr(u), "UR(type='bytes')")

    def test_validation(self) -> None:
        with self.assertRaises(TypeError):
            uUR.UR(type="bytes", cbor=b"\x41\x01")  # type: ignore[call-arg]
        for bad_type in ("", "BYTES", "-bytes", "bytes-", "has space"):
            with self.assertRaises(ValueError):
                uUR.UR(bad_type, b"\x41\x01")
        with self.assertRaises(ValueError):
            uUR.UR("bytes", b"")

    def test_equality_hash_and_reinit(self) -> None:
        a = uUR.UR("bytes", b"\x41\x01")
        b = uUR.UR("bytes", b"\x41\x01")
        c = uUR.UR("crypto-psbt", b"\x41\x01")
        d = uUR.UR("bytes", b"\x41\x02")
        self.assertEqual(a, b)
        self.assertEqual(hash(a), hash(b))
        self.assertEqual(len({a, b, c, d}), 3)
        self.assertNotEqual(a, c)
        self.assertNotEqual(a, d)
        self.assertNotEqual(a, ("bytes", b"\x41\x01"))

        empty1 = uUR.UR.__new__(uUR.UR)
        empty2 = uUR.UR.__new__(uUR.UR)
        self.assertEqual(empty1, empty2)
        self.assertNotEqual(empty1, a)
        self.assertIsNone(empty1.type)
        self.assertIsNone(empty1.cbor)
        self.assertEqual(repr(empty1), "UR(invalid)")

        # Failed re-init preserves previous payload; valid re-init replaces it.
        with self.assertRaises(ValueError):
            a.__init__("INVALID", b"\x41\x09")
        self.assertEqual(a.cbor, b"\x41\x01")
        a.__init__("bytes", b"\x41\x09")
        self.assertEqual(a.cbor, b"\x41\x09")

        # Idempotent explicit __del__.
        a.__del__()
        a.__del__()
        self.assertIsNone(a.type)


class TestEncoderDecoder(unittest.TestCase):
    def test_single_part_roundtrip(self) -> None:
        payload = bytes(range(16))
        cbor = uUR.Types.bytes_to_cbor(payload)
        u = uUR.UR("bytes", cbor)
        enc = uUR.UREncoder(u, 100)
        self.assertTrue(enc.is_single_part())
        self.assertFalse(enc.is_complete())
        self.assertEqual(enc.fountain_encoder.seq_len(), 1)

        part = enc.next_part()
        self.assertTrue(enc.is_complete())
        self.assertEqual(enc.next_part(), part)
        self.assertIn("seq_len=1", repr(enc))

        # Accept both str and bytes; result survives closing decoder.
        for wire in (part, part.encode("ascii")):
            dec = uUR.URDecoder()
            self.assertEqual(dec.state, uUR.DECODER_PROCESSING)
            self.assertIsNone(dec.result)
            state = dec.receive_part(wire)
            self.assertEqual(state, uUR.DECODER_OK)
            self.assertEqual(uUR.DECODER_OK, 0)
            res = dec.result
            dec.__del__()
            dec.__del__()
            self.assertEqual(res, u)
            self.assertEqual(uUR.Types.bytes_from_cbor(res.cbor), payload)

    def test_multipart_roundtrip_and_progress(self) -> None:
        payload = bytes((i * 37) & 0xFF for i in range(600))
        u = uUR.UR("bytes", uUR.Types.bytes_to_cbor(payload))
        enc = uUR.UREncoder(u, max_fragment_len=50, first_seq_num=0, min_fragment_len=10)
        self.assertFalse(enc.is_single_part())
        seq_len = enc.fountain_encoder.seq_len()
        self.assertGreater(seq_len, 1)

        dec = uUR.URDecoder()
        prev_w = 0.0
        state = uUR.DECODER_PROCESSING
        for i in range(seq_len * 3 + 20):
            part = enc.next_part()
            self.assertEqual(enc.is_complete(), i + 1 >= seq_len)
            if i == 1:
                continue  # skip a pure fragment so fountain recovery runs
            state = dec.receive_part(part)
            w = dec.estimated_percent_complete(weight_mixed_frames=True)
            self.assertGreaterEqual(w, prev_w)
            self.assertLessEqual(w, 1.0)
            prev_w = w
            if state == uUR.DECODER_OK:
                break
        self.assertEqual(state, uUR.DECODER_OK)
        self.assertEqual(dec.expected_part_count, seq_len)
        self.assertEqual(dec.received_parts_count, seq_len)
        self.assertGreaterEqual(dec.processed_parts_count, seq_len)
        self.assertEqual(dec.estimated_percent_complete(), 1.0)
        self.assertEqual(dec.result, u)

    def test_encoder_validation_and_gc(self) -> None:
        u = uUR.UR("bytes", b"\x50" + b"\x01" * 16)
        with self.assertRaises(TypeError):
            uUR.UREncoder("not-a-ur", 50)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            uUR.UREncoder(uUR.UR.__new__(uUR.UR), 50)
        for bad_kw in (
            {"max_fragment_len": 9},
            {"max_fragment_len": 2049},
            {"max_fragment_len": 50, "min_fragment_len": 0},
            {"max_fragment_len": 50, "min_fragment_len": 51},
            {"max_fragment_len": 50, "first_seq_num": -1},
            {"max_fragment_len": 50, "first_seq_num": 0xFFFFFFFF},
            {"max_fragment_len": 50, "min_fragment_len": 30},
        ):
            with self.assertRaises(ValueError):
                uUR.UREncoder(u, **bad_kw)

        big = uUR.UR("bytes", b"\x00" * (256 * 1024 + 100))
        with self.assertRaises(ValueError):
            uUR.UREncoder(big, 1000)

        enc = uUR.UREncoder(u, 50)
        view = enc.fountain_encoder
        enc.__del__()
        enc.__del__()
        self.assertEqual(view.seq_len(), 0)
        self.assertIsNone(enc.fountain_encoder)
        with self.assertRaises(RuntimeError):
            enc.next_part()

        # Cyclic GC on subclass storing its own FountainEncoder view.
        class Sub(uUR.UREncoder):
            pass

        sub = Sub(u, 50)
        sub.keep = sub.fountain_encoder
        ref = weakref.ref(sub)
        del sub
        gc.collect()
        self.assertIsNone(ref())

    def test_decoder_errors_and_close(self) -> None:
        dec = uUR.URDecoder()
        with self.assertRaises(TypeError):
            dec.receive_part(123)  # type: ignore[arg-type]
        self.assertEqual(dec.receive_part("not-a-ur"), uUR.DECODER_ERR_INVALID_SCHEME)
        self.assertEqual(dec.receive_part("\ud800"), uUR.DECODER_ERR_INVALID_SCHEME)
        self.assertEqual(
            dec.receive_part("ur:bytes/aeadaoax\x00"),
            uUR.DECODER_ERR_INVALID_SCHEME,
        )
        self.assertEqual(
            dec.receive_part("ur:bytes/+1-2/aeadaoaxae"),
            uUR.DECODER_ERR_INVALID_SEQUENCE_COMPONENT,
        )
        self.assertEqual(
            dec.receive_part("ur:bytes/1/2/3"),
            uUR.DECODER_ERR_INVALID_PATH_LENGTH,
        )

        # Re-init resets decoder.
        dec.__init__()
        self.assertEqual(dec.state, uUR.DECODER_PROCESSING)

        dec.__del__()
        self.assertEqual(dec.state, uUR.DECODER_ERR_NULL_POINTER)
        self.assertEqual(repr(dec), "URDecoder(closed)")
        self.assertEqual(dec.estimated_percent_complete(), 0.0)
        with self.assertRaises(RuntimeError):
            dec.receive_part("ur:bytes/aeadaoax")


class TestTypesAndFixtures(unittest.TestCase):
    def test_types_constants_and_errors(self) -> None:
        t = uUR.Types
        self.assertEqual(t.CRYPTO_PSBT_TAG, 310)
        self.assertEqual(t.CRYPTO_BIP39_TAG, 301)
        self.assertEqual(t.CRYPTO_ACCOUNT_TAG, 311)
        self.assertEqual(t.CRYPTO_OUTPUT_TAG, 308)
        self.assertEqual(t.CRYPTO_PSBT_TYPE, "crypto-psbt")
        self.assertEqual(t.CRYPTO_BIP39_TYPE, "crypto-bip39")
        self.assertEqual(t.CRYPTO_ACCOUNT_TYPE, "crypto-account")
        self.assertEqual(t.CRYPTO_OUTPUT_TYPE, "crypto-output")

        self.assertEqual(t.bytes_to_cbor(b""), b"\x40")
        self.assertEqual(t.bytes_from_cbor(b"\x40"), b"")
        self.assertEqual(t.psbt_to_cbor(b"psbt\xff"), b"\x45psbt\xff")
        self.assertEqual(t.psbt_from_cbor(b"\x45psbt\xff"), b"psbt\xff")

        for fn in (
            t.bytes_from_cbor,
            t.psbt_from_cbor,
            t.bip39_words_from_cbor,
            t.output_from_cbor,
            t.output_from_cbor_account,
        ):
            with self.assertRaises(ValueError):
                fn(b"\xff")

        with self.assertRaises(ValueError):
            t.bytes_to_cbor(b"\x00" * (BYTES_RAW_MAX_LEN + 1))

    def test_fixtures(self) -> None:
        res = _decode_all(_read_fragments(TEST_CASES / "bytes/bytes_1.UR_fragments.txt"))
        self.assertEqual(res.type, "bytes")
        self.assertEqual(
            uUR.Types.bytes_from_cbor(res.cbor),
            (TEST_CASES / "bytes/bytes_1.decoded.txt").read_bytes(),
        )

        res = _decode_all(_read_fragments(TEST_CASES / "PSBTs/PSBT_1.UR_fragments.txt"))
        self.assertEqual(res.type, uUR.Types.CRYPTO_PSBT_TYPE)
        self.assertEqual(
            uUR.Types.psbt_from_cbor(res.cbor),
            (TEST_CASES / "PSBTs/PSBT_1.psbt.bin").read_bytes(),
        )

        for name in ("mnemonic_1", "mnemonic_2"):
            res = _decode_all(_read_fragments(TEST_CASES / f"bip39/{name}.UR.txt"))
            self.assertEqual(res.type, uUR.Types.CRYPTO_BIP39_TYPE)
            expected = (TEST_CASES / f"bip39/{name}.words.txt").read_text().splitlines()
            self.assertEqual(uUR.Types.bip39_words_from_cbor(res.cbor), expected)

        res = _decode_all(_read_fragments(TEST_CASES / "output/output_1.UR_fragments.txt"))
        self.assertEqual(res.type, uUR.Types.CRYPTO_OUTPUT_TYPE)
        self.assertEqual(
            uUR.Types.output_from_cbor(res.cbor),
            (TEST_CASES / "output/output_1.descriptor.txt").read_text().strip(),
        )

        res = _decode_all(
            _read_fragments(TEST_CASES / "account/account_2.UR_fragments.txt")
        )
        self.assertEqual(res.type, uUR.Types.CRYPTO_ACCOUNT_TYPE)
        first_expected = (
            (TEST_CASES / "account/account_2.descriptor.txt").read_text().splitlines()[0]
        )
        self.assertEqual(uUR.Types.output_from_cbor_account(res.cbor), first_expected)


class TestSurfaceParity(unittest.TestCase):
    """Verify CPython `uUR` stays aligned with MicroPython `uUR.c` and C headers."""

    def test_matches_micropython_exports(self) -> None:
        mp_src = (REPO_ROOT / "uUR.c").read_text(encoding="utf-8")
        # Extract the first key (before the comma) of each table entry.
        def keys(table: str) -> set[str]:
            m = re.search(rf"{table}\[\]\s*=\s*\{{(.*?)\}};", mp_src, re.S)
            assert m is not None, table
            found = set(
                re.findall(r"\{\s*MP_ROM_QSTR\(MP_QSTR_(\w+)\)\s*,", m.group(1))
            )
            found.discard("__name__")
            return found

        cp_top = {n for n in dir(uUR) if not n.startswith("_")}
        cp_types = {n for n in dir(uUR.Types) if not n.startswith("_")}
        self.assertEqual(cp_top, keys("bc_ur_globals_table"))
        self.assertEqual(cp_types, keys("types_globals_table"))

    def test_matches_c_decoder_states(self) -> None:
        hdr = (REPO_ROOT / "src/ur_decoder.h").read_text(encoding="utf-8")
        m = re.search(r"typedef enum \{(.*?)\}\s*ur_decoder_state_t;", hdr, re.S)
        assert m is not None
        body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S)
        body = re.sub(r"//[^\n]*", "", body)
        expected: dict[str, int] = {}
        val = 0
        for entry in body.split(","):
            entry = entry.strip()
            if not entry:
                continue
            if "=" in entry:
                name, rhs = (p.strip() for p in entry.split("=", 1))
                val = int(rhs, 0)
            else:
                name = entry
            py_name = name.replace("UR_DECODER_ERROR_", "DECODER_ERR_").replace(
                "UR_DECODER_", "DECODER_"
            )
            expected[py_name] = val
            val += 1

        actual = {n: getattr(uUR, n) for n in dir(uUR) if n.startswith("DECODER_")}
        self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
