# The `tpe` Command-Line Tool

`tpe.exe` runs Total PE's analyses without the UI. It produces JSON for tools or text for people, and is suitable for scripts, CI pipelines and bulk triage.

```
tpe info <file>... [options]       a report of each file (JSON, or text with --text)
tpe scan <path>... [options]       reports of the PE files of directories, files and wildcards
tpe diff <old> <new> [options]     the differences between two files or two directories
tpe check <path>... [options]      whether files have the protections they must have
tpe cluster <path>... [options]    groups of files that are alike: variants, builds
```

Run `tpe` with no arguments for the full usage, or `tpe --version` for the version and the schema versions of its JSON output (`totalpe.report/1`, `totalpe.diff/1`, `totalpe.clusters/1`).

## `tpe info`

A report of each file, as JSON (default) or text (`--text`):

```
> tpe info C:\Windows\System32\notepad.exe --text

C:\Windows\System32\notepad.exe
  Type        PE32+ AMD64 executable, WINDOWS_GUI
  Timestamp   reproducible build (hash 0x0404247F)
  Entry point 0x19B0 (image base 0x140000000)
  Size        348,160 bytes
  SHA-256     ea719571805357175e89f9d5a1119aef7750e92696cf047afdbe29317e9ee0f0
  Imphash     268be09ca8965904aa2999c4cda914ac
  ssdeep      6144:cTF3FmqK4oOlIKqaLWmz0cFY5gfzDVlVXgJ:SF3FmX8IK7muY5GpX
  TLSH        T1E8749D11A2A404C5F83B9578C953C627F2B3F815672492CF0360A1799F77AE1793EBB2
  Version     10.0.29695.1001  Microsoft Corporation  Notepad
  PDB         notepad.pdb {71214FE5-84E2-172D-D7E9-F66ED162F865} 1
  Signature   in the catalog C:\WINDOWS\system32\CatRoot\{F750E6C3-...}\Microsoft-Windows-Notepad-...cat (signed by Microsoft Windows)
  Security    ASLR: enabled, High-entropy ASLR: enabled, DEP: enabled, Control Flow Guard: enabled, ...
  Imports     336 functions from 56 modules
  Sections
    .text         0x1000      144,251  6.30  CODE EXECUTE READ
    fothk        0x25000        4,096  0.02  CODE EXECUTE READ
    .rdata       0x26000       41,312  5.43  INITIALIZED_DATA READ
    ...
  Capabilities
    host-interaction/process/create          create a process  [T1106]
    host-interaction/registry/write          write to the registry  [T1112]
    ...
```

Choose what goes into the report with `--parts`, a comma-separated list of:

`file` `headers` `sections` `imports` `exports` `debug` `rich` `tls` `version` `signature` `security` `overlay` `anomalies` `capabilities` `rtti`

or `all`, or `default` (everything except `rtti`). `--all` is short for `--parts all`.

```
tpe info app.exe --parts file,sections,imports --compact
```

## `tpe scan`

Reports for every PE file of directories, files and wildcards, analyzed in parallel. The output is one JSON object per line (JSONL) and/or a CSV summary row per file.

```
tpe scan C:\Windows\System32\drivers -r --csv drivers.csv --jsonl drivers.jsonl
```

The CSV has these columns:

`path, sha256, machine, subsystem, isDll, isDriver, timestamp, company, fileVersion, signed, signatureKind, signer, trusted, aslr, dep, cfg, cet, maxEntropy, overlaySize, anomalyErrors, anomalyWarnings, imphash, ssdeep, tlsh, pdb, capabilities, yara, error`

Without `--jsonl` or `--csv`, the reports go to the standard output as JSONL.

## `tpe diff`

The differences between two files: headers, data directories, sections and their contents, imports, exports, resources, version and debug information, and how similar the files are.

```
> tpe diff C:\Windows\System32\notepad.exe C:\Windows\SysWOW64\notepad.exe --text

--- C:\Windows\System32\notepad.exe
+++ C:\Windows\SysWOW64\notepad.exe
  similarity: ssdeep 36 of 100, TLSH distance 154 (0 is alike)
  changed  file      Size: 348160 -> 309760
  changed  header    Machine: IMAGE_FILE_MACHINE_AMD64 -> IMAGE_FILE_MACHINE_I386
  changed  header    Number of Sections: 8 -> 6
  ...
  removed  directory Exception: Address 0x34000, Size 0x1140
  removed  section   fothk: RVA 0x25000, Virtual Size 0x1000, Raw Size 0x1000, Characteristics 0x60000020
```

Given two directories, `diff` compares their files by relative path: one line of JSON per file, or with `--text`, the files that differ. `--same` also lists items that did not change. The exit code follows `diff`: 0 means no differences, 1 means differences, 2 means trouble.

## `tpe check`

Verifies that files have the protections they must have. This is useful as a build gate or an audit.

```
> tpe check C:\Windows\System32\notepad.exe C:\Windows\System32\drivers\beep.sys --require aslr,dep,cfg,cet

2 files: 1 passed, 1 failed, 0 not analyzed, 0 skipped (not PE) [require aslr,dep,cfg,cet]
FAIL C:\Windows\System32\notepad.exe
  cet (CET shadow stack): disabled - The file is not marked CET compatible (/CETCOMPAT)
```

`--require` takes a comma-separated list of requirements:

| Requirement | Meaning |
|-------------|---------|
| `aslr` | `DYNAMIC_BASE` with relocations |
| `high-entropy-aslr` | `HIGH_ENTROPY_VA` (64-bit) |
| `dep` | `NX_COMPAT` |
| `cfg` | Control Flow Guard |
| `xfg` | Extended Flow Guard |
| `cet` | CET shadow stack compatible |
| `ehcont` | EH continuation targets |
| `gs` | Stack cookies |
| `safeseh` | SafeSEH (x86) |
| `no-wx` | No section is both writable and executable |
| `retpoline` | Retpoline |
| `force-integrity` | `FORCE_INTEGRITY` |
| `signed` | Has a signature (embedded or catalog) |
| `trusted` | The signature is valid and trusted by Windows (implies `--trust`) |
| `default` | `aslr,dep,cfg,gs,no-wx` |

`--fail-on info|warning|error` also fails files with anomalies of that severity or worse. A YARA match (with `--yara`) fails a file too. `-v` lists the files that pass, and `--json` writes JSON lines instead of text. **Exit code 3** means a file failed.

## `tpe cluster`

Groups files that are alike: variants of malware, builds of the same program, renamed copies.

```
> tpe cluster C:\Windows\System32\drivers --text -q

cluster 1: 3 files
  * C:\Windows\System32\drivers\ebpfcore.sys
      0 C:\Windows\System32\drivers\ebpfcore_preview.sys
      9 C:\Windows\System32\drivers\ebpfcore_lkg.sys

cluster 2: 3 files
  * C:\Windows\System32\drivers\iaLPSS2i_I2C.sys
     10 C:\Windows\System32\drivers\iaLPSS2i_I2C_BXT_P.sys
     22 C:\Windows\System32\drivers\iaLPSS2i_I2C_GLK.sys
...
```

Each cluster has a center (`*`) and the files close to it, with their scores against it. The file close to the most others becomes the first center, then the next among the files that are left, and so on.

| Option | Meaning |
|--------|---------|
| `--by tlsh` (default) | TLSH distance of at most `--threshold` (default 30) |
| `--by ssdeep` | ssdeep score of at least `--threshold` (default 50) |
| `--by imphash` | Identical import hash |
| `--csv <file>` | A row for each file of a cluster |
| `-v` | Also list the files that are in no cluster |

## Common options

**Reports** (`info`, `scan`)

| Option | Meaning |
|--------|---------|
| `--parts <list>`, `--all` | The parts of the report (see [`tpe info`](#tpe-info)) |
| `--trust` | Ask Windows whether signatures are valid and trusted |
| `--no-resolve` | Do not name imports by ordinal from this system's DLLs |
| `--no-catalog` | Do not look up the system catalogs that sign files without an embedded signature |
| `--max-exports <n>` | List at most *n* exports per file |
| `--yara <path>` | Match YARA rules: a `.yar`/`.yara` file, a directory of them (recursively), or compiled `.yarc` rules. Rule files with errors are left out and listed. |
| `--yara-timeout <s>` | Seconds allowed for the rules on each file (default 60, 0 for no limit) |
| `--capabilities <path>` | Extra capability rules (a JSON file or a directory of `.json` files), in addition to the built-in ones |

**Output**

| Option | Meaning |
|--------|---------|
| `--text` | Text instead of JSON (`info`, `diff`, `cluster`) |
| `--json` | JSON lines instead of text (`check`) |
| `--compact` | JSON on one line |
| `-o <file>` | Write to a file instead of the standard output |

**Searching** (`scan`, `check`, `cluster`, directory `diff`)

| Option | Meaning |
|--------|---------|
| `-r`, `--recursive` | Search subdirectories |
| `--include <specs>` | File patterns separated by `;` (default: `*.exe;*.dll;*.sys;*.ocx;*.cpl;*.scr;*.drv;*.efi;...`) |
| `-j <n>` | Files to analyze at once (default: the number of processors) |
| `-q`, `--quiet` | No progress or summary on the standard error |

Files that do not start with `MZ` are skipped and counted.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Some files could not be read or are not PE files (`diff`: the files differ) |
| 2 | Bad arguments (`diff`: a file could not be read) |
| 3 | `check`: some files do not meet the requirements |

## Examples

Fail a build if any binary lacks the standard mitigations or is unsigned:

```
tpe check out\bin -r --require default,cet,signed
```

Inventory the drivers of a machine as CSV, with YARA rules:

```
tpe scan C:\Windows\System32\drivers --csv drivers.csv --yara rules\ -q
```

Find which samples of a collection are variants of each other:

```
tpe cluster samples\ -r --by tlsh --threshold 40 --csv clusters.csv
```

Extract the imports of a file with `jq`:

```
tpe info app.dll --parts imports | jq ".imports[].module"
```
