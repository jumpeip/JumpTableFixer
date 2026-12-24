# Jump Table Fixer

A Ghidra 12.2 extension for functions that decompile to

```c
/* WARNING: Could not recover jumptable at 0x0040899d. Too many branches */
/* WARNING: Treating indirect jump as call */
(*UNRECOVERED_JUMPTABLE)(UNRECOVERED_JUMPTABLE);
```

The decompiler prints this for every indirect jump it cannot follow, whatever the reason. The extension looks at why:

| Cause | What it does |
|---|---|
| **Known target.** Delphi 10.4 and later end a `finally` block with `PUSH next` ... `POP EAX; JMP EAX`. Without the target, the rest of the function is missing. | Continues at the target |
| **Jump table** without a bounds check the decompiler understands, or with more than 1024 entries | Reads the entries from memory and sets a switch override |
| **Tail call**: the stack is back where it was at the start of the function | Flow override `CALL_RETURN` |
| **Pointer in memory**, such as `JMP [import]`. The decompiler often shows the right call but keeps the warning. | Flow override `CALL_RETURN` |
| Anything else (for example a changed stack pointer) | Leaves it alone and sets a bookmark |

Every change is checked by decompiling the function again. It is taken back if the jump is still open or the function
now runs into bad code.

## Install

Download the zip from [Releases](https://github.com/jumpeip/JumpTableFixer/releases), then in Ghidra 12.2:
File > Install Extensions > `+` > the zip, and restart.

To build it yourself, run `gradle` with `GHIDRA_INSTALL_DIR` set to your Ghidra folder. The zip ends up in `dist/`.

## Use

- **Auto-analysis:** runs by itself ("Jump Table Fixer" in the analysis options).
- **Programs already analyzed:** Analysis > One Shot > Jump Table Fixer.
- **Script `FixJumpTables.java`:** lists every jump and what was done; "Preview" changes nothing.

Results are bookmarked (type Analysis, category "Jump Table Fixer").

| Option | Default | |
|---|---|---|
| Recover jump tables | on | |
| Follow jumps to known addresses | on | |
| Mark tail calls | on | |
| Treat all other unrecovered jumps as calls | off | Only hides the warning |
| Set bookmarks | on | |
| Maximum entries per table | 4096 | |
| Decompiler timeout (sec) | 60 | Per function |

## How a table's size is found

From the conditions in front of the jump if they limit the index. Otherwise entries are read until one is no code of this
function, or another table starts. At least three entries with two different targets are needed. The report says
"size from its contents" in that case: check those if a switch looks odd.

## Results

Unrecovered jumps, counted before and after by a separate script:

| Program | Before | After |
|---|---|---|
| Delphi 10.4, x86 | 1323 | 5 |
| Delphi 12, x86 | 946 | 3 |
| Older Delphi compiler (`ddc.exe`), x86 | 7 | 2 |
| Delphi 10.4, x64 (delay loading, stack switch) | 4 | 4 |
| Windows 11 system files, x64 (`cmd`, `notepad`, `findstr`, `robocopy`, `msvcrt`, `jscript`) | 99 | 7 |
| Windows 11 system files, x86 (`cmd`, `msvcrt`, `vbscript`) | 23 | 4 |
| Go, x64 and x86 (4 programs) | 14 | 10 |

In the Windows files nearly all were jumps to an imported function at the end of a function: the code was already right, only
the warning goes away. What is left there and in Go switches stacks or is a jump helper of the runtime.

In `test/src/tables.c`, built with MSVC for x86 and x64, optimized and not, every table was read with its real size
(6 to 1500 entries). A full analysis of the Delphi 10.4 program took 477 instead of 322 seconds.

## Limits

- Tested headless only, not yet in the GUI.

- Tested on x86 and x64 Windows programs only.
- "Switch with 1 destination removed" at the top of a function is Ghidra's note about a known target, and harmless.
- The decompiler forgets an override with one target when it restarts a function. For those jumps the instruction in front
  of the jump gets the target as its fall-through instead.
- Case values of a table whose index does not start at 0 may be shown as addresses.

## Tests

The scripts in `test/` need Git Bash and `GHIDRA_INSTALL_DIR`. They use their own Ghidra profile and projects in `test/work`.

- `build.sh` builds the extension, `build_bins.ps1` the samples (MSVC)
- `import.sh <tag> <exe> <true|false>`: full analysis with or without the extension
- `survey.sh`, then `fix.sh <tag>`: runs it on copies of analyzed projects

## License

[Apache License 2.0](LICENSE)
