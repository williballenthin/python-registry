#!/usr/bin/python
# -*- coding: utf-8 -*-
import unittest

from Registry import RegistryParse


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


if __name__ == "__main__":
    unittest.main(verbosity=2)
