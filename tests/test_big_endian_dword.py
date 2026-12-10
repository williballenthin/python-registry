#!/usr/bin/python
# -*- coding: utf-8 -*-
import os
import struct
import unittest

from Registry import Registry, RegistryParse


class TestBigEndianDword(unittest.TestCase):
    def test_inline_value(self):
        # A VK record whose 4 bytes of data are stored in the data offset field.
        vk = (b"vk" + struct.pack("<H", 0) + struct.pack("<I", 0x80000004) +
              struct.pack(">I", 0x12345678) + struct.pack("<I", RegistryParse.RegBigEndian) +
              struct.pack("<H", 1) + b"\x00\x00")
        self.assertEqual(0x12345678, RegistryParse.VKRecord(vk, 0, None).data())


    def test_windows_hive(self):
        # windows_values.hive was written by Windows itself (RegLoadAppKey + RegSetValueEx)
        path = os.path.join(os.path.dirname(__file__), "reg_samples", "windows_values.hive")
        root = Registry.Registry(path).root()
        self.assertEqual(0x12345678, root.value("big_endian").value())
        self.assertEqual(0x12345678, root.value("dword").value())


if __name__ == "__main__":
    unittest.main(verbosity=2)
