"""Read the same values from direct and segmented storage written by Windows."""
import os

import pytest

from Registry import Registry, RegistryParse


SAMPLES = os.path.join(os.path.dirname(__file__), "reg_samples", "value_storage")
LARGE_BINARY = b"Windows registry value sample.\n" * 700
LARGE_TEXT = u"Windows registry text sample.\n" * 350


@pytest.mark.parametrize("filename, minor", [("legacy.hive", 3), ("segmented.hive", 5)])
def test_native_value_storage(filename, minor):
    hive = Registry.Registry(os.path.join(SAMPLES, filename))
    assert (hive._regf.major_version(), hive._regf.minor_version()) == (1, minor)
    root = hive.root()
    assert root.value("SmallDword").value() == 42
    assert root.value("SmallBinary").value() == b"small value sample"
    assert root.value("LargeBinary").value() == LARGE_BINARY
    assert root.value("LargeText").value() == LARGE_TEXT

    record = root.value("LargeBinary")._vkrecord
    cell = RegistryParse.HBINCell(record._buf, record.data_offset(), record)
    if minor == 3:
        assert cell.raw_data()[:len(LARGE_BINARY)] == LARGE_BINARY
    else:
        assert isinstance(cell.child(), RegistryParse.DBRecord)
        assert cell.child().large_data(len(LARGE_BINARY)) == LARGE_BINARY


@pytest.mark.parametrize("value_name", ["LargeBinary", "LargeText"])
def test_legacy_value_cell_is_read_directly(value_name, monkeypatch):
    hive = Registry.Registry(os.path.join(SAMPLES, "legacy.hive"))
    value = hive.root().value(value_name)
    value_cell_offset = value._vkrecord.data_offset()
    inspected_offsets = []
    original = RegistryParse.HBINCell.data_id

    def observe_data_id(cell):
        inspected_offsets.append(cell.offset())
        return original(cell)

    monkeypatch.setattr(RegistryParse.HBINCell, "data_id", observe_data_id)
    if value_name == "LargeBinary":
        assert value.value() == LARGE_BINARY
    else:
        assert value.value() == LARGE_TEXT
    assert value_cell_offset not in inspected_offsets
