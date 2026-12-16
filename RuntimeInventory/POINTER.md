# Moved to monobrau/depmap

The DepMap endpoint scripts that lived in `RuntimeInventory/` have moved to the private repository **monobrau/depmap**, under `endpoint/RuntimeInventory/`:

https://github.com/monobrau/depmap/tree/main/endpoint/RuntimeInventory

Old pinned `raw.githubusercontent.com/monobrau/work_ahk/<commit>/RuntimeInventory/...` URLs still work, because work_ahk history was not rewritten and this repository is public.

Please make new changes to these scripts in monobrau/depmap.

## Frozen copy kept for existing links

`RuntimeInventory/Invoke-RuntimeInventory.ps1` is kept here, byte-for-byte unchanged (1.2.0, sha256
`0abd5f6f1e754dad9ff4f6cd0c222d8019da071434f422ca4e0ab9926329925a`), so existing Automate scripts and ScreenConnect
commands that download `raw.githubusercontent.com/monobrau/work_ahk/main/RuntimeInventory/Invoke-RuntimeInventory.ps1`
keep working. It will not be updated here. New one-liners should use the DepMap pinned download:

https://depmap.lab.river-run.com/dl/0abd5f6f1e754dad9ff4f6cd0c222d8019da071434f422ca4e0ab9926329925a/Invoke-RuntimeInventory.ps1
