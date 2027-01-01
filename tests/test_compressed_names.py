import struct
import unittest

from Registry import RegistryParse


class TestCompressedNames(unittest.TestCase):
    """Compressed (8-bit) names keep one byte per UTF-16 code unit below U+0100."""
    name = u"a\x80\x90\x9f\xe9"

    def test_key_name(self):
        buf = bytearray(0x4C) + self.name.encode("latin-1")
        buf[0:2] = b"nk"
        struct.pack_into("<H", buf, 0x2, 0x0020)  # KEY_COMP_NAME
        struct.pack_into("<H", buf, 0x48, len(self.name))
        self.assertEqual(self.name, RegistryParse.NKRecord(bytes(buf), 0, None).name())

    def test_value_name(self):
        buf = bytearray(0x14) + self.name.encode("latin-1")
        buf[0:2] = b"vk"
        struct.pack_into("<H", buf, 0x2, len(self.name))
        struct.pack_into("<H", buf, 0x10, 0x0001)  # VALUE_COMP_NAME
        self.assertEqual(self.name, RegistryParse.VKRecord(bytes(buf), 0, None).name())


if __name__ == "__main__":
    unittest.main()
