# File Carver
# Digital Forensics Project

A Python-based file carver that recovers deleted or hidden JPEG and PNG image
files from raw disk images using binary signature (magic byte) analysis.
Built as part of a Cybersecurity / Digital Forensics course project.

> **Platform:** Kali Linux (recommended)
> **Language:** Python 3.8+

<img width="617" height="743" alt="Image" src="https://github.com/user-attachments/assets/6b49b2d6-e186-4090-800f-3876104511da" />
---

## Table of Contents

1. [Project Overview](#project-overview)
2. [How It Works](#how-it-works)
3. [Project Structure](#project-structure)
4. [File & Folder Descriptions](#file--folder-descriptions)
5. [Usage of this File Carver ](#usage)
6. [Understanding the Output](#understanding-the-output)
7. [Known Limitations](#known-limitations)
8. [Legal & Ethical Notice](#legal--ethical-notice)
9. [Author](#author)
10. [License](#license)

---

## Project Overview

When a file is deleted, the operating system removes its entry from the
filesystem, but the actual binary data often remains on the storage
device until it is overwritten. 
A **file carver** exploits this by scanning raw binary data directly, looking for the known byte patterns that mark the beginning and end of specific file formats.

This project implements a file carver from scratch in Python. It:
- Reads a raw disk image as a flat binary file
- Searches for JPEG and PNG file signatures (magic bytes)
- Extracts all matching byte sequences and saves them as image files
- Validates recovered files using Python's Pillow library
- Reports all findings with byte offsets, file sizes, and file counts

This is the same fundamental technique used by professional forensic
tools such as **Autopsy**, **Foremost**, and **Scalpel**.
Scanning raw binary data for known file signatures (headers and footers)
to recover files without relying on filesystem metadata.

> **Sources:**
> - Richard III, G.G. & Roussev, V. *Scalpel: A Frugal, High Performance File Carver* (2005).
>   Proceedings of the Digital Forensic Research Workshop (DFRWS).
>   https://dfrws.org/sites/default/files/session-files/2005_USA_paper-scalpel_-_a_frugal_high_performance_file_carver.pdf

> - Kendall, K. & Kornblum, J.  *Foremost* (2001). U.S. Air Force Office of Special Investigations.
>   https://linux.die.net/man/1/foremost

> - Kali Linux Tools *Scalpel official documentation*.
>   https://www.kali.org/tools/scalpel/

---

### What is the same

| Aspect | Professional Tools | This Tool |
|--------|--------------------|-----------|
| Core technique | Header + footer signature matching | Header + footer signature matching |
| JPEG signatures | `FF D8 FF` / `FF D9` | `FF D8 FF` / `FF D9` |
| PNG signatures | `89 50 4E 47` / `IEND + CRC` | `89 50 4E 47` / `IEND + CRC` |
| Filesystem independence | Yes! reads raw binary data | Yes! reads raw binary data |
| Works on deleted files | Yes | Yes |

---

### What is different

| Aspect | Professional Tools | This Tool |
|--------|--------------------|-----------|
| **Memory model** | Chunked processing, image is read in 10 MB blocks at a time, never fully loaded into RAM (confirmed in the DFRWS 2005 Scalpel paper) | Entire image loaded into memory at once with `f.read()`, will crash with `MemoryError` on images larger than available RAM |
| **JPEG end detection** | Footer search only | `jpeg_walker()`, parses the JPEG marker structure mathematically, jumping from marker to marker using their length fields to find the real `FF D9` at a genuine marker boundary, not inside pixel data |
| **Fragmented files** | Advanced tools use heuristics to attempt reassembly of fragmented files | Not supported, assumes all file bytes are contiguous in the image |
| **File type coverage** | Dozens to hundreds of formats via a config file (`scalpel.conf`) | JPEG and PNG only |
| **Performance** | Multithreaded, asynchronous I/O, optional GPU acceleration (Scalpel v2.0) | Single-threaded, synchronous I/O |
| **Configuration** | External config file, fully user-customisable signatures | Hardcoded signatures, `MAX_FILE_SIZE` adjustable at runtime via shell |
| **Interface** | Command-line flags | Interactive shell built with Python's `cmd` module |
| **Validation** | Not built-in, separate tools used | Built-in `validate` command using PIL's `img.verify()` |

---

## How It Works

File carving relies on the fact that every file format has a known,
fixed byte sequence at its start (header) and often at its end (footer).

| Format | Header (Hex)              | Footer (Hex)          |
|--------|---------------------------|-----------------------|
| JPEG   | `FF D8 FF`                | `FF D9`               |
| PNG    | `89 50 4E 47 0D 0A 1A 0A` | `49 45 4E 44 AE 42 60 82` |

The carver:
1. Loads the entire disk image into memory as a bytes object
2. Searches for a known header signature using `bytes.find()`
3. When found, searches forward for the corresponding footer
4. Extracts everything between header and footer (inclusive)
5. Writes the extracted bytes to a numbered output file
6. Advances the cursor past the recovered file and repeats
7. Stops when no more headers are found in the remaining data

---

## Project Structure

```
fileCarver/
│
├── src/
│   ├── carver.py           # Main carver: interactive shell + carving logic + validation
│
├── data/
│   └── test.img            # Raw disk image used for testing (created with dd)
│
├── output/                 # Recovered files written here by carver.py
│   └── recovered_0000.jpg  # Example1
│   └── recovered_0001.png  # Example2
│
├── install.sh              # Installer --> run once with: sudo bash install.sh
└── README.md               # Project documentation
```

---

## Files Descriptions

### `src/carver.py` - Main File Carving fuctions

This is the heart of the project. It contains all the carving logic.

**What it contains:**
- The magic byte sequences for JPEG and PNG defined as Python bytes literals
  so they can be searched directly in binary data. Also defines `MAX_FILE_SIZE`
  as a default 10 MB upper cap that can be overridden by the user at runtime
  using `set maxsize` in the shell before running.

- The main entry point.
  Creates the output directory, loads the disk image into memory in
  binary mode, then calls the two format-specific carvers in
  sequence and prints the total recovery count.

- A helper function `jpeg_walker()` that walks the JPEG marker structure
  mathematically to locate the exact end of file. It reads each marker's
  2-byte length field and jumps forward by exactly that many bytes, landing
  on real marker boundaries and never inside pixel data. When it reaches
  the Start of Scan marker (`FF DA`) it scans forward for the first `FF D9`
  which at that point is guaranteed to be the real end of image. Returns -1
  if the structure is corrupt or truncated.

- The function that scans the loaded bytes object for all JPEG headers
  then searches forward from each header for the corresponding footer.
  First attempts to locate the exact end of file using `jpeg_walker()`
  which parses the JPEG marker structure mathematically, correctly
  recovering all file sizes including small JPEGs. If the marker walker
  fails due to corrupt structure it falls back to footer search with a
  10 KB minimum size check. Skips truncated files, oversized matches,
  and false positive headers that fail the `VALID_MARKERS` check.

- The same algorithm is used for PNGs.
  PNG recovery is more reliable than JPEG because the PNG footer
  (`IEND` + fixed CRC `AE 42 60 82`) is highly unique and almost
  never appears by coincidence in random data.
  
- The interactive shell built using Python's built-in `cmd` module.
  Gives the user a prompt-based interface to configure options, run
  the carver, and validate results, in addition to a verbose mode 
  that helps with details .

### `src/carver.py` Built-in File Validator

After running the carver, type `validate` in the shell to check every recovered file
in your output directory.

**What it does step by step:**

1. Checks that `output` is set in your options, if not, it warns you
2. Checks that the output directory actually exists on disk, if not, it tells you to run first
3. Lists all files in the directory with `os.listdir()`, sorted alphabetically
4. For each file, opens it with PIL and calls `img.verify()` which checks the file's
   internal structure and checksums without fully loading the pixel data into memory
5. Prints `[OK]` in beige if the file passed, or `[FAIL]` in red with the exact error if it did not
6. Prints a final summary showing how many files are valid and how many failed

**What `img.verify()` actually catches:**

| Result | Cause |
|--------|-------|
| `[OK]` | PIL confirmed the file's internal structure is intact |
| `[FAIL] image file is truncated` | The footer was found but the file was cut off before the last bytes |
| `[FAIL] cannot identify image file` | The extracted bytes are not a valid image at all --> false positive |
| `[FAIL] broken data stream` | The file opened but its internal data is corrupt |

### Shell Commands Reference

| Command | Example | Description |
|---------|---------|-------------|
| `set image <path>` | `set image data/test.img` | Path to the disk image to carve |
| `set output <path>` | `set output output/` | Directory to save recovered files |
| `set maxsize <MB>` | `set maxsize 20` | Override the 10 MB per-file safety cap |
| `set verbose on/off` | `set verbose on` | Print every carving decision in detail |
| `show options` | `show options` | Display current configuration table |
| `run` | `run` | Start carving the configured image |
| `validate` | `validate` | Validate recovered files with PIL |
| `explain jpeg\|png` | `explain jpeg` | Print format breakdown and hex structure |
| `clear` | `clear` | Clear the terminal and reprint banner |
| `exit` / `quit` | `exit` | Exit the tool cleanly |

### Verbose Mode

Enable verbose mode before running to get a detailed log of every carving decision:
```
filecarver > set verbose on
filecarver > run
```

In verbose mode, the carver prints for every candidate header:
- The byte offset and raw hex of the header
- Whether the fourth byte passed the `VALID_MARKERS` check
- Whether the JPEG marker walker succeeded or fell back to footer search
- The file size and whether it passed the min/max size bounds
- The exact byte range written to disk

### `installer.sh` - System Installer

It is a bash script that sets up `filecarver` as a system-wide
command on Kali Linux. You run it once and never touch it again.

```bash
sudo bash install.sh
```

After that, typing `filecarver` from any directory on the system launches the tool instantly.

---

#### What It Does Step by Step

**1. Checks you are running as root**
The installer needs root privileges to write to `/usr/local/bin` and run pip system-wide. 
If you forget `sudo` it exits immediately with a clear
error instead of failing halfway through.

**2. Verifies Python3 is installed**
Checks if Python3 is available on the system. If not, it installs it automatically via `apt-get`.

**3. Installs Pillow**
Runs `pip install Pillow --break-system-packages` to install the only external dependency the project needs (used by `validate.py`).

**4. Makes `carver.py` executable**
Runs `chmod +x` on `carver.py` so Linux allows it to be run directly as a command without needing `python3` in front of it.

**5. Checks for the shebang line**
Verifies that `carver.py` has `#!/usr/bin/env python3` as its first line.
This line tells Linux which interpreter to use every time the file is executed.
 If it is missing the installer adds it automatically.

**6. Creates the system symlink**
Creates a symbolic link at `/usr/local/bin/filecarver` pointing to
`src/carver.py`. Since `/usr/local/bin` is in the system PATH, typing `filecarver` in any terminal from any directory will find and run the tool immediately.

**7. Creates the project directory structure**
Ensures all required folders (`data/`, `output/`, `tests/screenshots/`,`report/`) exist, even on a fresh clone.

---

#### To Uninstall

```bash
sudo rm /usr/local/bin/filecarver
```
## Basic usage

### 1 — Clone the repository
```bash
git clone https://github.com/Gligits/fileCarver.git
cd fileCarver
```

### 2 — Run the installer
```bash
sudo bash install.sh
```
This handles everything: dependencies, permissions, and system command
registration. Only needs to be done once.

### 3 — Create a test disk image
```bash
**Create blank image**
dd if=/dev/zero of=data/test.img bs=1M count=50

**Format as FAT32**
mkfs.fat data/test.img

**Mount it**
mkdir /tmp/testmount
mount -o loop data/test.img /tmp/testmount

**Copy images onto the filesystem**
cp yourphoto.jpg /tmp/testmount/
cp yourimage.png /tmp/testmount/

**Delete them**
rm /tmp/testmount/*.jpg
rm /tmp/testmount/*.png

**Unmount**
umount /tmp/testmount
```
### 4 — Launch the tool
```bash
filecarver
```

### 5 — Configure your options inside the shell
```
filecarver > set image data/test.img
filecarver > set output output/
filecarver > set maxsize 10
```

### 6 — Run the carver
```
filecarver > run
```

### 7 — Validate the recovered files
```
filecarver > validate
```

### 8 — Find your recovered files
Check the output directory you set in Step 5.
```bash
ls -lh output/
```

## Understanding the Output

Every line the carver prints is prefixed with a symbol that indicates
what kind of message it is:

| Symbol | Color | Meaning |
|--------|-------|---------|
| `[*]` | Blue | Informational |
| `[+]` | Beige | Success  |
| `[!]` | Yellow | Warning  |
| `[!]` | Red | Error |

**Recovery line explained:**
```
[+] JPEG recovered: offset 1024 -> 29441 (28417 bytes) -> output/recovered_0000.jpg
```

| Part | Meaning |
|------|---------|
| `offset 1024` | Byte position in the disk image where the header was found |
| `-> 29441` | Byte position where the footer ended |
| `(28417 bytes)` | Total size of the recovered file |
| `output/recovered_0000.jpg` | Where the file was saved |

**Validation line explained:**
```
[OK]   recovered_0000.jpg
[FAIL] recovered_0001.jpg --> image file is truncated
```
`OK` means PIL verified the file's internal structure as a valid image.
`FAIL` means the file is corrupt, incomplete, or a false positive
extraction.

---

## Known Limitations

- **RAM usage:** The entire disk image is loaded into memory at once with
  `f.read()` inside `carve_files()`. This works for test images up to a
  few hundred MB but will crash with `MemoryError` on large real-world
  disk images. A chunked streaming approach would be required for
  production use.

- **Premature JPEG footers:** The carver first attempts to parse the JPEG
  marker structure mathematically using `jpeg_walker()` to locate the
  exact end of file regardless of size. If the structure is corrupt or
  unreadable it falls back to footer search with a 10 KB minimum size
  check. Only corrupt JPEGs under 10 KB may still be skipped.


- **Fragmented files:** Both `carve_jpegs()` and `carve_pngs()` assume
  the file's bytes sit in one uninterrupted sequence in the image. If a
  file was fragmented across non-contiguous sectors on the original device
  the carver will not recover it correctly.

- **Fully overwritten files cannot be recovered:** Once deleted file data
  has been overwritten by new data on the filesystem, the raw bytes are
  gone permanently. The carver can only recover files whose binary content
  is still physically present in the image, deletion removes the
  filesystem entry but the data remains until overwritten.


## Legal & Ethical Notice

> This tool is developed only for educational purposes:

- Only run this carver on disk images **you created yourself**.
- Applying file carving to any device or image you do not own and
  have not been given written authorisation to analyse is **illegal**
  under computer fraud laws in most jurisdictions.
- Do not store real personal data or real forensic evidence in this
  project directory.

---

## Author

- **Username:** @Gligits
- **Name:** Nesrine B
- **Project type:** Cybersecurity - Digital Forensics
- **Date:** 13-03-2026

## License
This project is licensed under the MIT License — see the LICENSE file for details.
