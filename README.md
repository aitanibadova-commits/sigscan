# 🔎 sigscan

**A fast signature-based file scanner in C++20, with its own YARA-like rule language.**
Find webshells, reverse shells, credential dumpers, leaked private keys and miners on a server: one pass over
each file, every signature at once, all cores busy.

![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus&logoColor=white)
![CI](https://github.com/aitanibadova-commits/sigscan/actions/workflows/ci.yml/badge.svg)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![Speed](https://img.shields.io/badge/throughput-~270%20MB%2Fs%20on%202%20cores-orange)

```text
$ sigscan -r rules/ /var/www /etc/cron.d
PHP_Webshell_Generic       /var/www/uploads/avatar.php   [$eval_post@0x7]
Cron_Download_And_Execute  /etc/cron.d/sysupdate         [$every_min@0x0, $pipe_bash@0x33, $wget@0xf]
EICAR_Test_File            /var/www/eicar.com            [$eicar@0x0]
3 files matched
```

## Rule language

```c
rule PHP_Webshell_Generic {
  meta:
    severity = "high"                       // low | medium | high | critical
    description = "PHP code that executes attacker-supplied input"
  strings:
    $eval_b64  = "eval(base64_decode(" nocase
    $eval_post = "eval($_POST[" nocase
    $magic     = { 7F 45 4C 46 }            // hex bytes
    $stub      = { 4D 5A ?? 00 }            // ?? = any byte
    $wide      = "cmd.exe" wide             // UTF-16LE
  condition:
    ($eval_b64 or $eval_post) and not $magic at 0 and filesize < 1MB
}
```

| Condition | Meaning |
|---|---|
| `$a` | string `$a` occurs anywhere |
| `$a at 0` | occurs at that exact offset (great for file magic) |
| `any of them` / `all of them` / `2 of them` | counting |
| `filesize < 64KB`, `filesize > 1MB` | size limits (`KB`, `MB` suffixes) |
| `and`, `or`, `not`, `( )` | the usual precedence: `not` > `and` > `or` |

String modifiers: `nocase`, `wide`. Escapes: `\n \t \r \0 \\ \" \xNN`. Comments: `//` and `/* */`.
Syntax errors come with a line number: `default.rules:line 42: undefined string $b`.

## Bundled rules ([`rules/default.rules`](rules/default.rules))

| Rule | Severity | Catches |
|---|---|---|
| `EICAR_Test_File` | high | the standard antivirus test file, at offset 0 |
| `PHP_Webshell_Generic` | high | `eval($_POST[…])`, `eval(base64_decode(…))`, `system($_GET[…])` and friends |
| `Linux_Reverse_Shell` | high | `bash -i >& /dev/tcp/…`, `nc -e /bin/sh`, `mkfifo` pipes, `pty.spawn` |
| `PowerShell_Download_Cradle` | high | `IEX` + `DownloadString`, hidden window + `-EncodedCommand` |
| `Credential_Dumper_Strings` | critical | strings from well-known credential dumping tools |
| `Private_Key_Material` | high | RSA / OpenSSH / EC / PKCS#8 / PGP private keys in files (not inside binaries) |
| `Crypto_Miner` | medium | `stratum+tcp://` pool URLs, miner configs |
| `Cron_Download_And_Execute` | medium | `* * * * * … curl … \| sh` style persistence |
| `ELF_Packed_With_UPX` | low | UPX-packed Linux binaries |
| `Windows_Executable` | low | PE files where they should not be |

Tuned on a real system: scanning `/usr/lib/x86_64-linux-gnu` (3 189 files, 1.1 GB) gives **0 false positives**.

## Build & use

```bash
git clone https://github.com/aitanibadova-commits/sigscan && cd sigscan
cmake -S . -B build && cmake --build build -j
./build/sigscan -r rules/ /var/www
./build/sigscan -r rules/ --json /home | jq -r 'select(.severity=="critical") | .file'
./build/sigscan -r my.rules --check          # validate rules only
```

```text
-r, --rules <file|dir>   rule file or a directory of *.rules (repeatable)
-j, --threads <n>        worker threads (default: all cores)
    --max-size <MB>      skip larger files (default 64)
    --json               JSON lines output
-q, --quiet              only print matches
exit codes: 0 nothing found · 1 matches · 2 error
```

## How it works

```mermaid
flowchart LR
    R[*.rules] --> P[parser<br/>recursive descent, line numbers]
    P --> C[compiler<br/>longest fixed run of each string = atom]
    C --> A1[Aho–Corasick DFA<br/>case-sensitive atoms]
    C --> A2[Aho–Corasick DFA<br/>nocase atoms]
    F[files] --> W[thread pool]
    W --> A1 & A2
    A1 & A2 --> V[verify full pattern<br/>at candidate offset, wildcards]
    V --> E[evaluate condition AST]
    E --> O[text / JSON]
```

1. **Atoms.** For every string the compiler takes its longest run of fixed bytes (`{ 4D 5A ?? 00 }` → `4D 5A`).
2. **Aho–Corasick.** All atoms go into one automaton, turned into a full DFA (a `next` entry for each of the 256 byte values),
   so scanning is one table lookup per byte, whatever the number of signatures. nocase atoms get a second automaton
   that runs on a lowercased copy of the file.
3. **Verification.** Each atom hit is checked against the whole pattern at the implied start offset, wildcards included.
4. **Conditions** are parsed into an AST once and evaluated per file from the recorded offsets.

The automaton is tested against a naive search on random patterns and texts.

```
include/ss/aho_corasick.hpp   multi-pattern search
include/ss/rules.hpp          rule language: lexer, parser, condition evaluation
include/ss/scanner.hpp        compilation, matching, parallel directory walk
src/main.cpp                  command line
rules/default.rules           bundled signatures
tests/test_main.cpp           9 tests
```

## Roadmap

- [ ] regular expressions in strings
- [ ] `#a > 3` (occurrence count) and `$a in (0..1024)` ranges
- [ ] memory-mapped I/O for very large files

## License

MIT
