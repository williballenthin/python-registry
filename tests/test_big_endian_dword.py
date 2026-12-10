#!/usr/bin/python
# -*- coding: utf-8 -*-
import struct
import unittest

from Registry import RegistryParse


class TestBigEndianDword(unittest.TestCase):
    def test_inline_value(self):
        # A VK record whose 4 bytes of data are stored in the data offset field.
        vk = (b"vk" + struct.pack("<H", 0) + struct.pack("<I", 0x80000004) +
              struct.pack(">I", 0x12345678) + struct.pack("<I", RegistryParse.RegBigEndian) +
              struct.pack("<H", 1) + b"\x00\x00")
        self.assertEqual(0x12345678, RegistryParse.VKRecord(vk, 0, None).data())


if __name__ == "__main__":
    unittest.main(verbosity=2)
