# LFI Payload Generator

A small Python script that generates Local File Inclusion / path traversal
test payloads for a target file, with selectable encoding and WAF-evasion
categories. Built for CTFs, bug bounty, and authorized pentest engagements.

> **Use responsibly.** Only run this against targets you own or have
> explicit written authorization to test (a CTF box, a bug bounty program
> in scope, your own lab). Unauthorized testing is illegal.

## Features

- Traversal payloads at depths 1–10 (`../`, `../../`, ... up to 10 levels)
- 24 selectable encoding / bypass categories (see table below)
- Zero dependencies — pure Python 3 standard library
- Outputs to stdout or a file, ready to pipe into Burp Intruder, ffuf, or wfuzz

## Requirements

- Python 3.6+

No external packages needed.

## Usage

```bash
python3 lfi.py <target_file> [-e ENCODINGS] [-o OUTPUT_FILE]
```

| Argument | Description |
|---|---|
| `target` | Target file path, e.g. `etc/passwd` (positional, required) |
| `-e`, `--encodings` | Comma-separated list of encoding categories, or `all` (default: `basic`) |
| `-o`, `--out` | Write payloads to a file instead of printing to stdout |

### Examples

```bash
# Basic traversal payloads (depths 1-10) against /etc/passwd
python3 lfi.py etc/passwd

# A few specific bypass categories
python3 lfi.py etc/passwd -e double,overlong,unicode

# Every category, saved to a file for Burp Intruder / ffuf
python3 lfi.py etc/passwd -e all -o payloads.txt

# Target a different file
python3 lfi.py windows/win.ini -e dotslash,percent,case
```

`-e all` generates ~800 unique payloads for a single target file.

## Encoding categories

| Category | What it does |
|---|---|
| `basic` | Plain `../` traversal, with and without a leading slash |
| `dotslash` | Obfuscated traversal sequences (`....//`, `..;/`, etc.) |
| `percent` | Single percent-encoding of `.` and `/` |
| `double` | Double / triple URL-encoding |
| `overlong` | Overlong / invalid UTF-8 encodings |
| `unicode` | Unicode / `%u`-style encodings |
| `case` | Case variation (upper, alternating) |
| `nullbyte` | Legacy null-byte truncation (old PHP < 5.3.4) |
| `control` | Control-character insertion inside keywords |
| `pad` | Junk suffixes/padding to dodge fixed patterns |
| `fragment` | Filename fragmenting (`etc/./passwd`, hex-escaped chars) |
| `slash` | Mixed/doubled slash variants |
| `semicolon` | Matrix-parameter / path-param tricks |
| `hexoctal` | Hex/octal byte-escape variants |
| `selfref` | Self-referential `.` padding tricks |
| `overflow` | Long junk padding to probe fixed-length inspection |
| `html` | HTML entity encoding of `.` and `/` |
| `backslash` | Backslash-style separator swaps |
| `utf16` | UTF-16-flavored escape representations |
| `utf32` | UTF-32-flavored escape representations |
| `mixed` | Partially percent-encoded payloads |
| `partial` | Only a prefix/suffix portion encoded |
| `base64` | Base64-wrapped delivery (`data://`, `php://filter`) |
| `wrapper` | PHP wrapper payloads (`php://filter`, `php://input`, `data://`) |

Run `python3 lfi.py -h` for the full list inline.

## Disclaimer

This tool generates test strings only — it does not send any network
requests. What you do with the output is your responsibility. The author
is not responsible for misuse.

## License

MIT