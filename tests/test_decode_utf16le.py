#!/usr/bin/python
# -*- coding: utf-8 -*-
import os
import unittest

from Registry import Registry, RegistryParse


class TestDecodeUtf16le(unittest.TestCase):
    def test_string_with_low_byte_zero_character(self):
        # U+3000 is 00 30 in UTF-16LE: with the high byte of "b" it forms an
        # unaligned 00 00 that is not the terminator.
        s = u"ab　cd"
        self.assertEqual(s, RegistryParse.decode_utf16le((s + u"\x00").encode("utf-16le")))

    def test_stops_at_aligned_terminator(self):
        self.assertEqual(u"abc", RegistryParse.decode_utf16le(u"abc\x00def\x00".encode("utf-16le")))
        self.assertEqual(u"abc", RegistryParse.decode_utf16le(b"a\x00b\x00c\x00\x00\x00"))
        self.assertEqual(u"abc", RegistryParse.decode_utf16le(b"a\x00b\x00c\x00\x00"))


    def test_windows_hive(self):
        # windows_values.hive was written by Windows itself (RegLoadAppKey + RegSetValueEx)
        path = os.path.join(os.path.dirname(__file__), "reg_samples", "windows_values.hive")
        root = Registry.Registry(path).root()
        self.assertEqual(u"ab\u3000cd", root.value("ideographic_space").value())
        self.assertEqual(u"x\u3000%TEMP%", root.value("expand").value())
        self.assertEqual(u"plain", root.value("ascii").value())


    def test_does_not_interpret_leading_bom_bytes(self):
        # Registry strings are UTF-16LE with no BOM: decoding with "utf16"
        # drops U+FEFF and byte-swaps the whole string after U+FFFE.
        for s in (u"\ufeffabc", u"\ufffeabc"):
            self.assertEqual(s, RegistryParse.decode_utf16le((s + u"\x00").encode("utf-16le")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
