# Windows value-storage fixtures

A fresh Windows Server 2022 runner generated both files. Each hive contains the same four values at its root. The small DWORD and binary values provide controls. The large binary value is 21,700 bytes and the large UTF-16LE string is 21,002 bytes, including its terminator.

Windows created `legacy.hive` as a private application hive with `RegLoadAppKeyW`, wrote its values with `RegSetValueExW`, and flushed it with `RegFlushKey`. Windows wrote a version 1.3 hive with direct storage. For `segmented.hive`, the offline registry library created an empty hive, wrote the same values with `ORSetValue`, and saved it with `ORSaveHive` targeting Windows 7. The resulting hive is version 1.5 and uses segmented storage for the large values. The generator reopened both files with `OROpenHive` and compared every value's type and bytes using `ORGetValue`.

To generate a fresh pair on Windows, run the linked script with an empty output directory. Windows supplies file metadata such as timestamps, so hashes can differ between runs. [Generator](https://github.com/jsibitoye/python-registry/blob/9da41a301e3d98367026183095fc8bf28556c3a9/testing/native_value_storage/generate.py) · [Fixture generation run](https://github.com/jsibitoye/python-registry/actions/runs/48915021932)
