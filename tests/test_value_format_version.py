import struct

import pytest

from Registry import Registry, RegistryParse


def value_record(payload, data_type, minor_version, segmented=False, base_offset=0):
    """Build bounded base-block, hive-bin and value records for a normal value."""
    buffer = bytearray(base_offset + 0x10000)
    hbin_offset = base_offset + 0x1000
    next_cell = [hbin_offset + 0x20]

    def cell(data):
        offset = next_cell[0]
        size = (len(data) + 4 + 7) & ~7
        struct.pack_into("<i", buffer, offset, -size)
        buffer[offset + 4:offset + 4 + len(data)] = data
        next_cell[0] += size
        return offset - hbin_offset

    value_offset = cell(b"\x00" * 20)
    if segmented:
        chunks = [payload[i:i + 0x3fd8] for i in range(0, len(payload), 0x3fd8)]
        offsets = [cell(chunk) for chunk in chunks]
        list_offset = cell(b"".join(struct.pack("<I", offset) for offset in offsets))
        data_offset = cell(b"db" + struct.pack("<HI", len(offsets), list_offset))
    else:
        data_offset = cell(payload)

    value = b"vk" + struct.pack("<HIIIHH", 0, len(payload), data_offset, data_type, 0, 0)
    start = hbin_offset + value_offset + 4
    buffer[start:start + len(value)] = value
    buffer[base_offset:base_offset + 4] = b"regf"
    struct.pack_into("<II", buffer, base_offset + 0x14, 1, minor_version)
    buffer[hbin_offset:hbin_offset + 4] = b"hbin"
    struct.pack_into("<II", buffer, hbin_offset + 4, 0, 0xf000)
    struct.pack_into("<i", buffer, next_cell[0], len(buffer) - next_cell[0])

    data = bytes(buffer)
    regf = RegistryParse.REGFBlock(data, base_offset, None)
    hbin = RegistryParse.HBINBlock(data, hbin_offset, regf)
    value_cell = RegistryParse.HBINCell(data, hbin_offset + value_offset, hbin)
    return value_cell.child()


def forbid_segmented_reader(self, length):
    raise AssertionError("Direct legacy value data must not enter the segmented reader")


@pytest.mark.parametrize("minor_version", [2, 3])
@pytest.mark.parametrize("data_type", [RegistryParse.RegBin, RegistryParse.RegNone])
def test_legacy_binary_db_prefix(monkeypatch, minor_version, data_type):
    payload = b"db:ordinary registry value\n" * 700
    value = value_record(payload, data_type, minor_version)
    monkeypatch.setattr(RegistryParse.DBRecord, "large_data", forbid_segmented_reader)

    assert value.raw_data() == payload
    assert Registry.RegistryValue(value).value() == payload


@pytest.mark.parametrize("data_type", [
    RegistryParse.RegSZ, RegistryParse.RegExpandSZ,
    RegistryParse.RegMultiSZ, RegistryParse.RegLink,
])
def test_legacy_text_db_prefix(monkeypatch, data_type):
    # U+6264 has the little-endian byte representation b"db".
    text = u"\u6264" + u"/segment" * 1100 + u"\x00"
    if data_type == RegistryParse.RegMultiSZ:
        text += u"\x00"
    payload = text.encode("utf-16le")
    value = value_record(payload, data_type, 3)
    monkeypatch.setattr(RegistryParse.DBRecord, "large_data", forbid_segmented_reader)

    assert value.raw_data() == payload


@pytest.mark.parametrize("minor_version", [2, 3])
@pytest.mark.parametrize("payload", [b"db:short data", b"normal direct data\n" * 1000])
def test_legacy_direct_controls(minor_version, payload):
    assert value_record(payload, RegistryParse.RegBin, minor_version).data() == payload


@pytest.mark.parametrize("minor_version", [4, 5, 6])
def test_modern_segmented_data(minor_version):
    payload = b"normal segmented data\n" * 1000
    value = value_record(payload, RegistryParse.RegBin, minor_version, segmented=True)

    assert value.data() == payload


def test_legacy_version_from_parent_header(monkeypatch):
    payload = b"db:ordinary registry value\n" * 700
    value = value_record(payload, RegistryParse.RegBin, 3, base_offset=128)
    monkeypatch.setattr(RegistryParse.DBRecord, "large_data", forbid_segmented_reader)

    assert value.raw_data() == payload


def test_segmented_record_without_base_block():
    payload = b"normal segmented data\n" * 1000
    value = value_record(payload, RegistryParse.RegBin, 5, segmented=True)
    value.parent().parent()._parent = None

    assert value.data() == payload
