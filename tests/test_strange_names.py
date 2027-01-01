"""Hive written by Windows, from issue #32 (StrangeNames.zip)."""
import os

from Registry import Registry

HIVE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reg_samples", "StrangeNames")


def test_compressed_and_utf16_names_stay_distinct():
    # key_\x9f is stored compressed, key_\u0178 as UTF-16LE
    names = [k.name() for k in Registry.Registry(HIVE).root().subkeys()]

    assert names == [u"key_\x9f", u"key_\u0178"]
