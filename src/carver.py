#!/usr/bin/env python3
import os, cmd, sys
from datetime import datetime
from PIL import Image

# This is going to be the main carver script
# It scans a raw disk image (a binary file representing a storage device)
# and recovers JPEG and PNG image files by searching for their known
# binary signatures (magic bytes).
# It additionally provides an interactive shell for configuring options and validating
# the recovered files using PIL's verify() method to ensure they are genuine images.
# The code is organized into three main sections:
# 1. Constant definitions for file signatures and colors
# 2. The main carving functions (carve_jpegs and carve_pngs) that implement the
#    actual recovery logic based on header/footer searching.
# 3. The FileCarverShell class that implements the interactive command-line interface
#    using Python's built-in cmd module, allowing users to set options, run the carver,
#    validate recovered files, and more.


# ─────────────────────────────────────────────────────────────────────────────
# Constant definition for the signatures (magic bytes)
# These are the exact byte sequences that mark the beginning and end
# of each file format at the binary level. Every valid JPEG or PNG file
# in existence starts and ends with these bytes, this is guaranteed by
# the format specifications (JFIF/Exif for JPEG, ISO 15948 for PNG).
# We define them as Python bytes literals (b'...') so we can search for
# them directly inside the raw binary data of the disk image.
# ─────────────────────────────────────────────────────────────────────────────

JPEG_HEADER = b'\xff\xd8\xff' #start-of-image (SOI).
# Every JPEG file begins with these 3 bytes, regardless of content or size.

JPEG_FOOTER = b'\xff\xd9' #end-of-image (EOI) marker.
# Every complete JPEG file ends with these 2 bytes.

PNG_HEADER = b'\x89PNG\r\n\x1a\n'
# 89 50 4E 47 0D 0A 1A 0A : the 8-byte PNG signature.
# The leading \x89 is a non-ASCII byte that helps detect transmission
# corruption. The rest spells "PNG" followed by control characters
# that detect line-ending conversions (\r\n vs \n).

PNG_FOOTER = b'IEND\xaeB\x60\x82'
# 49 45 4E 44 AE 42 60 82 : the PNG IEND chunk ending.
# Every PNG file ends with the IEND chunk, and its CRC checksum is
# always AE 42 60 82 (because IEND carries no data, the CRC is fixed).
# This makes the PNG footer extremely reliable and unique.

MAX_FILE_SIZE = 10 * 1024 * 1024
# Safety cap of 10 MB per recovered file.
# Without this limit, a false-positive header match followed by a very
# distant footer could cause us to extract hundreds of MB of garbage data.
# 10 MB is a reasonable upper bound for a typical photo image file.

# ─────────────────────────────────────────────────────────────────────────────
# COLOR CONSTANTS
# \033[38;5;223m = beige/cream (256-color terminal code)
# \033[38;5;216m = slightly warmer beige for accents
# \033[1;37m     = bold white for headers and important labels
# \033[0;37m     = normal white/gray for secondary text
# \033[1;31m     = red for errors
# \033[1;33m     = yellow for warnings
# \033[0m        = reset all colors back to terminal default
# ─────────────────────────────────────────────────────────────────────────────

BEIGE        = '\033[38;5;223m'   # beige/cream — main color
BEIGE_ACCENT = '\033[38;5;216m'   # slightly warmer beige for accents
BOLD_WHITE   = '\033[1;37m'       # bold white for titles and labels
DIM_WHITE    = '\033[0;37m'       # dim white for secondary text
RED          = '\033[1;31m'       # red for errors
YELLOW       = '\033[1;33m'       # yellow for warnings
BLUE         = '\033[1;34m'       # blue for info messages
RESET        = '\033[0m'          # reset to default


# ─────────────────────────────────────────────────────────────────────────────
# BANNER
# ─────────────────────────────────────────────────────────────────────────────
VERSION = "1.0.0"

BANNER = f"""
{BEIGE}
███████╗██╗██╗     ███████╗ ██████╗ █████╗ ██████╗ ██╗   ██╗███████╗██████╗
██╔════╝██║██║     ██╔════╝██╔════╝██╔══██╗██╔══██╗██║   ██║██╔════╝██╔══██╗
█████╗  ██║██║     █████╗  ██║     ███████║██████╔╝██║   ██║█████╗  ██████╔╝
██╔══╝  ██║██║     ██╔══╝  ██║     ██╔══██║██╔══██╗╚██╗ ██╔╝██╔══╝  ██╔══██╗
██║     ██║███████╗███████╗╚██████╗██║  ██║██║  ██║ ╚████╔╝ ███████╗██║  ██║
╚═╝     ╚═╝╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝╚═╝  ╚═╝
{RESET}
{DIM_WHITE}  ─────────────────────────────────────────────────────────────────{RESET}
{BEIGE}        /\_____/\\                                                  {RESET}
{BEIGE}       /  o   o  \\      {BOLD_WHITE}[ Digital Forensics File Carver    ]{RESET}
{BEIGE}      ( ==  ^  == )     {DIM_WHITE}[ Recover JPEG/PNG from disk images]{RESET}
{BEIGE}       )         (      {DIM_WHITE}[ Version {BEIGE}v{VERSION}{DIM_WHITE}                   ]{RESET}
{BEIGE}      (           )     {DIM_WHITE}[ by {BEIGE}@Gligits{DIM_WHITE}                        ]{RESET}
{BEIGE}     ( (  )   (  ) )    {DIM_WHITE}[ Type {BEIGE}help{DIM_WHITE} for available commands    ]{RESET}
{BEIGE}    (__(__)___(__)__)    {RESET}
{DIM_WHITE}  ─────────────────────────────────────────────────────────────────{RESET}
"""

# ─────────────────────────────────────────────────────────────────────────────
#################   Main scanning function   #################################
# ─────────────────────────────────────────────────────────────────────────────
#
# This function accepts the path to the disk image and an output directory.
# This is the entry point of the carver. It is responsible for three things:
#   1. Creating the output directory if it does not already exist.
#   2. Opening the disk image file in binary read mode ('rb') and loading
#      its entire content into memory as a single bytes object called 'data'.
#      This gives us a flat sequence of bytes representing the raw disk,
#      which we can then search through using Python's built-in .find() method.
#   3. Calling the two format-specific carving functions (carve_jpegs and
#      carve_pngs) and summing the total number of files recovered.
#
# WHY WE LOAD THE WHOLE IMAGE INTO MEMORY?:
# Loading the entire image at once (f.read()) is the simplest approach and
# works well for test images up to ~500 MB on a typical machine. It allows
# us to use bytes.find() which is fast and handles the search internally.
# The trade-off is RAM usage, for very large real-world disk images (100 GB+)
# a chunked streaming approach would be needed instead.
#
# ─────────────────────────────────────────────────────────────────────────────
def carve_files(image_path, output_dir, verbose=False):
    # Create the output directory if it doesn't exist yet.
    os.makedirs(output_dir, exist_ok=True)
    # Open the disk image in binary read mode ('rb').
    # 'rb' is critical, opening in text mode ('r') would corrupt binary data
    # by interpreting byte sequences as text characters and applying
    # line-ending conversions, which would break our signature searches.
    with open(image_path, 'rb') as i:
        data = i.read()
    # At this point, 'data' is a single bytes object containing every byte
    # of the disk image in order, from byte 0 (sector 0) to the last byte.

    print(f'{BLUE}  [*] Loaded {len(data):,} bytes from {image_path}{RESET}')
    # The :, format specifier adds thousands separators for readability (so You see 52,428,800 instead of 52428800). 
    # This is just for nicer output when printing the size of the loaded image.
    if verbose:
        print(f'{DIM_WHITE}  [~] Verbose mode ON! every decision will be explained{RESET}')
    # We call the JPEG carver and store the number of files it recovered.
    count = carve_jpegs(data, output_dir, verbose=verbose)

    # We call the PNG carver and add its count to the running total.
    # += means count = count + carve_pngs(...)
    count += carve_pngs(data, output_dir, verbose=verbose)
    print(f'{BEIGE}  [+] Carving complete!! {count} file(s) recovered.{RESET}')

# ─────────────────────────────────────────────────────────────────────────────
##################  Implementing the JPEG carving  ###########################
# ─────────────────────────────────────────────────────────────────────────────
#
# This function scans the loaded bytes object for all JPEG headers,
# then finds the corresponding footer after each one.

# The idea is: a JPEG file is just a sequence of bytes that always
# starts with FF D8 FF and ends with FF D9. So if we find FF D8 FF somewhere
# in the disk image, and then find FF D9 after it, the bytes in between
# (inclusive) are very likely a JPEG file, even if the filesystem has no
# record of it existing.
#
# The function uses a while True loop that keeps searching forward through
# the data until no more JPEG headers can be found. The variable 'search_from'
# tracks our current position in the data so we always move forward and
# never re-examine bytes we have already processed.
#
# For each header found:
#   - We first attempt to parse the JPEG marker structure mathematically
#     using jpeg_walker() to locate the exact end of the file.
#   - If the marker walker fails (corrupt structure), we fall back to
#     footer search with a 10 KB minimum size check.
#   - If no footer is found, the file is truncated (damaged)  we skip it.
#   - If the extracted size exceeds MAX_FILE_SIZE, we skip it (false positive).
#   - Otherwise, we write the bytes from header to end into a .jpg file.
#
# WHY start_index=0 as a parameter?:
# This allows the function to number output files starting from any index,
# which would be useful if you wanted to call carve_jpegs multiple times
# and avoid overwriting previously saved files. For normal use it stays at 0.
# for now it is not used but it is there for future extensibility if we want to add features 
# like carving other file types or running multiple passes with different settings.
#
# ─────────────────────────────────────────────────────────────────────────────

def jpeg_walker(data, start):
    # Walks through the JPEG marker structure mathematically to find the
    # exact end of the file instead of blindly searching for FF D9.
    # Every JPEG marker starts with FF followed by a type byte.
    # Most markers also have a 2-byte length field telling us how many
    # bytes to skip forward. This lets us jump from marker to marker
    # without ever landing inside pixel data where FF D9 can appear
    # by coincidence and cause premature termination.

    i = start + 2
    # Skip the 2-byte SOI marker (FF D8), it has no length field
    while i < len(data) - 1:
        if data[i] != 0xFF:
            # Not a marker boundary, advance one byte and keep scanning
            i += 1
            continue
        marker = data[i + 1]
        if marker == 0xD9:
            # real end of image found at a genuine marker boundary
            # This is guaranteed to be the true EOI, not pixel data
            return i + 2
        if marker in (0x00, 0xD8):
            # FF 00 = stuffed byte (FF inside compressed data, not a marker)
            # FF D8 = nested SOI (should not appear but skip it safely)
            i += 2
            continue
        if marker == 0xDA:
            # FF DA = Start of Scan, raw compressed image data follows.
            # This section has no length field so we cannot skip it mathematically.
            # We scan forward byte by byte from here for the real FF D9.
            # Any FF D9 found after SOS is the genuine end of image.
            j = i + 2
            while j < len(data) - 1:
                if data[j] == 0xFF and data[j + 1] == 0xD9:
                    return j + 2
                j += 1
            return -1
            # No FF D9 found after SOS, file is truncated
        if i + 3 < len(data):
            # All other markers carry a 2-byte length field at bytes i+2 and i+3.
            # Read the length and jump forward by exactly that many bytes to land
            # on the next marker, this is how we skip over marker data safely.
            length = (data[i + 2] << 8) + data[i + 3]
            i += 2 + length
        else:
            break
    return -1
# If the marker structure is exhausted without finding EOI that means that the file is either corrupt or truncated
# what the carve_jpegs function does is it searches for the JPEG header, 
# then uses jpeg_walker to try to find the exact end of the file by parsing the JPEG structure.
# If that fails, it falls back to searching for the FF D9 footer with a minimum size check. 
# If a valid file is found, it writes it to disk and continues searching for the next one until no more headers are found.
#
def carve_jpegs(data, output_dir, start_index=0, verbose=False):
    count = 0
    # Tracks how many JPEG files we have successfully recovered so far.
    # Also used to number the output filenames (recovered_0000.jpg, etc..)

    search_from = 0
    # This is our cursor, the byte offset from which we start each new search.
    # It starts at 0 (the very beginning of the disk image) and advances
    # forward each iteration so we never scan the same bytes twice.

    VALID_MARKERS = [0xe0, 0xe1, 0xdb, 0xfe, 0xc0, 0xc2]
    # The fourth byte of a JPEG header (FF D8 FF XX) is not fixed, but it must be
    # one of these valid marker bytes that indicate the file type and structure.

    while True:
        # Keep looping until we run out of JPEG headers to find

        header = data.find(JPEG_HEADER, search_from)
        # bytes.find(pattern, start) searches for 'pattern' starting at
        # byte offset 'search_from'. It returns the index of the first match,
        # or -1 if the pattern is not found anywhere after search_from.

        if header == -1:
            break
            # No more JPEG headers found anywhere in the remaining data.

        if verbose:
            print(f'\n{DIM_WHITE}  [~] Potential JPEG header at offset {header}{RESET}')
            print(f'{DIM_WHITE}      Bytes: {data[header:header+4].hex(" ").upper()}{RESET}')

        if header + 3 >= len(data) or data[header + 3] not in VALID_MARKERS:
            # header + 3 >= len(data) : it means that header is too close to the end of the
            # image to have a fourth byte: skip it to avoid an IndexError crash.
            # data[header + 3] not in VALID_MARKERS : the fourth byte does not match any known JPEG marker: this is a false positive header match.
            if verbose:
                print(f'{YELLOW}  [~] Fourth byte {hex(data[header+3])} not in VALID_MARKERS, false positive detected, skipping{RESET}')
            search_from = header + 1
            continue
        if verbose:
            print(f'{DIM_WHITE}      Fourth byte {hex(data[header+3])} passed VALID_MARKERS check{RESET}')
            print(f'{DIM_WHITE}  [~] Attempting JPEG marker walk to find exact end...{RESET}')

        # Attempt marker walker first
        # Try to find the exact end of file by parsing the JPEG marker
        # structure mathematically. This correctly handles all file sizes
        # including small JPEGs that the old MIN_FILE_SIZE check would skip.
        end = jpeg_walker(data, header)

        if end == -1:
            # Marker walker failed, fall back to footer search
            # The JPEG structure is corrupt or unreadable. Fall back to the
            # simple footer search approach with a minimum size check to
            # filter out the most obvious premature footer matches.
            if verbose:
                print(f'{YELLOW}  [~] Marker walker failed, structure corrupt, falling back to footer search{RESET}')
            footer = data.find(JPEG_FOOTER, header + len(JPEG_HEADER))
            if footer == -1:
                # No footer was found after this header.
                # This means the JPEG file was truncated, it starts in the image
                # but its end was overwritten or cut off. We cannot recover it fully.
                print(f'{YELLOW}  [!] JPEG at {header} : no footer found (truncated){RESET}')
                search_from = header + 1
                # Move just one byte past the current header and try again.
                # We advance by only 1 (not by len(JPEG_HEADER)) because there
                # might be another valid header starting at header+1 or header+2.
                continue
            end = footer + len(JPEG_FOOTER)
            file_size = end - header
            # premature JPEG footer mitigation (fallback only)
            # Only applied when the marker walker has already failed meaning
            # the file structure is corrupt. In that case a file under 10 KB
            # is almost certainly a premature footer match, not a real file.
            MIN_FILE_SIZE = 10 * 1024
            if file_size < MIN_FILE_SIZE:
                if verbose:
                    print(f'{YELLOW}  [~] File is {file_size} bytes, under 10 KB minimum after fallback, skipping{RESET}')
                print(f'{YELLOW}  [!] JPEG at {header} : undersized after fallback ({file_size} bytes) skipping{RESET}')
                search_from = header + 1
                continue
        else:
            if verbose:
                print(f'{DIM_WHITE}  [~] Marker walker succeeded,real EOI found at offset {end}{RESET}')

        file_size = end - header
        # 'end' is the byte offset just after the last byte of the footer.
        # len(JPEG_FOOTER) = 2, so end = footer + 2.
        # The slice data[header:end] will give us the complete JPEG file bytes.
        # Calculate how many bytes this recovered file contains.
        # This is also used to detect unreasonably large false positives.

        if verbose:
            print(f'{DIM_WHITE}  [~] File size: {file_size:,} bytes, checking bounds...{RESET}')
            print(f'{DIM_WHITE}      MIN check : {file_size} > 0, PASS{RESET}')
            print(f'{DIM_WHITE}      MAX check : {file_size} < {MAX_FILE_SIZE:,} , {"PASS" if file_size <= MAX_FILE_SIZE else "FAIL"}{RESET}')

        if file_size > MAX_FILE_SIZE:
            # If the distance between header and footer is larger than our cap,
            # this is almost certainly a false positive, the header bytes appeared
            # by coincidence in random data, and the "footer" we found is not
            # actually related to it. We skip this match.
            print(f'{YELLOW}  [!] Skipping oversized JPEG at {header} ({file_size} bytes){RESET}')
            search_from = header + 1
            continue

        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        out_path = os.path.join(output_dir, f'recovered_{timestamp}_{start_index+count:04d}.jpg')
        # Build the output file path.
        # os.path.join handles the directory separator correctly on all OSes.
        # f'recovered_{timestamp}_{start_index+count:04d}.jpg' produces filenames like:
        # recovered_20260312_120000_0000.jpg, recovered_20260312_120000_0001.jpg ...
        # The timestamp prefix prevents overwriting files from previous runs.
        # :04d means "format as a decimal integer, padded to 4 digits with zeros."

        with open(out_path, 'wb') as out:
            # Open the output file in binary write mode ('wb').
            # 'wb' is essential because we are writing raw bytes, not text.
            out.write(data[header:end])
            # data[header:end] is a bytes slice containing exactly the bytes
            # from the start of the JPEG header to the end of the JPEG footer.
            # Writing this slice to disk produces a valid, viewable JPEG file.

        if verbose:
            print(f'{DIM_WHITE}  [~] Writing bytes {header} to {end} → {out_path}{RESET}')

        print(f'{BEIGE}  [+] JPEG recovered: offset {header} -> {end} ({file_size} bytes) -> {out_path}{RESET}')
        count += 1
        # Increment the recovered file counter.

        search_from = end
        # Move our search cursor to just after this file's footer.
        # This ensures we don't re-scan bytes we just extracted, and that
        # the next iteration searches for the next JPEG after this one.

    return count
    # Return the total number of JPEG files recovered, so carve_files()
    # can add it to the PNG count for the final summary.

# ─────────────────────────────────────────────────────────────────────────────
##################  Implementing PNG carving  ################################
# ─────────────────────────────────────────────────────────────────────────────
#
# This function has the same pattern as the JPEG one.
# The PNG footer is always 8 bytes long: the IEND chunk type (4 bytes)
# followed by its CRC checksum (4 bytes = AE 42 60 82).
# Because IEND contains no data, its CRC is always identical, making
# the PNG footer one of the most reliable footers in file carving.
#
# what is different from jpeg:
# PNG is a chunk-based format. The file is made up of sequential chunks,
# each with a 4-byte length, 4-byte type, variable data, and 4-byte CRC.
# The last chunk is always IEND, which has zero data bytes and a fixed CRC.
# This means the PNG footer (IEND + CRC) is 8 bytes and completely unique,
# the byte sequence AE 42 60 82 following "IEND" almost never appears by
# coincidence, making PNG carving far more reliable than JPEG carving.
#
# The algorithm is identical to carve_jpegs: 
# - search for header 
# - search for footer
# - validate size 
# - write to file
# - advance cursor
# - repeat.
#
# ─────────────────────────────────────────────────────────────────────────────

def carve_pngs(data, output_dir, start_index=0, verbose=False):
    # Remember:
    # The PNG footer is always 8 bytes long when including the IEND chunk
    # (last 4 bytes = AE 42 60 82, the fixed CRC of the empty IEND chunk)
    count = 0
    # Tracks how many PNG files we have successfully recovered.
    search_from = 0
    # Our cursor into the data, starts at the beginning of the disk image.

    while True:
        # Keep looping until no more PNG headers are found.
        header = data.find(PNG_HEADER, search_from)
        # Search for the 8-byte PNG signature starting from our current cursor.
        # Returns -1 if not found.

        if header == -1:
            break
            # No more PNG headers in the remaining data, we are done.

        if verbose:
            print(f'\n{DIM_WHITE}  [~] Potential PNG header at offset {header}{RESET}')
            print(f'{DIM_WHITE}      Bytes: {data[header:header+8].hex(" ").upper()}{RESET}')

        footer = data.find(PNG_FOOTER, header + len(PNG_HEADER))
        # Search for the PNG footer starting just after the header.

        if footer == -1:
            # No IEND footer found after this PNG header.
            # The file is truncated, its end was overwritten or cut off.
            print(f'{YELLOW}  [!] PNG at {header} : no footer found (truncated){RESET}')
            search_from = header + 1
            # Advance by 1 byte and try again from the next position.
            continue

        end = footer + len(PNG_FOOTER)
        # end = the byte offset just after the last byte of the PNG footer.
        # len(PNG_FOOTER) = 8, so end = footer + 8.
        # data[header:end] will contain the complete PNG file.

        file_size = end - header
        # Number of bytes in this candidate PNG file.

        if verbose:
            print(f'{DIM_WHITE}  [~] IEND footer found at offset {footer}{RESET}')
            print(f'{DIM_WHITE}      CRC: {data[footer+4:footer+8].hex(" ").upper()},fixed CRC confirms genuine PNG footer{RESET}')
            print(f'{DIM_WHITE}  [~] File size: {file_size:,} bytes, checking bounds...{RESET}')
            print(f'{DIM_WHITE}      MAX check : {file_size} < {MAX_FILE_SIZE:,} , {"PASS" if file_size <= MAX_FILE_SIZE else "FAIL"}{RESET}')

        if file_size > MAX_FILE_SIZE:
            # The distance between header and footer exceeds our safety cap.
            # This is almost certainly a false positive match, skip it.
            print(f'{YELLOW}  [!] Skipping oversized PNG at {header} ({file_size} bytes){RESET}')
            search_from = header + 1
            continue

        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        out_path = os.path.join(output_dir, f'recovered_{timestamp}_{start_index+count:04d}.png')
        # Build the output filename: recovered_0000.png, recovered_0001.png, etc.
        # os.path.join ensures the path separator is correct for the OS.

        with open(out_path, 'wb') as out:
            # Open a new file in binary write mode.
            out.write(data[header:end])
            # Write exactly the bytes from PNG header to PNG footer (inclusive).
            # This produces a complete, valid PNG file on disk.

        if verbose:
            print(f'{DIM_WHITE}  [~] Writing bytes {header} to {end} → {out_path}{RESET}')

        print(f'{BEIGE}  [+] PNG recovered: offset {header} -> {end} ({file_size} bytes) -> {out_path}{RESET}')
        count += 1
        # Increment the recovered file counter.
        search_from = end
        # Move the cursor to just after this file's footer so the next
        # iteration searches for the next PNG after this one.

    return count
    # Return the total number of PNG files recovered.

# ─────────────────────────────────────────────────────────────────────────────
# INTERACTIVE SHELL
# ─────────────────────────────────────────────────────────────────────────────
#
# This class uses Python's built-in 'cmd' module to create an interactive
# shell. The cmd module handles:
#   - Reading input from the user at a prompt
#   - Routing commands to the correct do_*() method
#   - Built-in help command generation
#   - Up-arrow command history on Linux
#
# Every method named do_something() becomes a command called 'something'.
# For example do_run() is called when the user types 'run'.
# ─────────────────────────────────────────────────────────────────────────────

class FileCarverShell(cmd.Cmd):

    # The prompt the user sees on every line
    prompt = f'{BEIGE}filecarver{RESET} > '

    # Suppress the default cmd.Cmd intro message, we print BANNER instead
    intro = ''

    def __init__(self):
        super().__init__()
        # These are the options the user configures before running.
        # None means not set yet, run() will catch this and warn the user.
        self.options = {
            'image':   None,   # Path to the disk image to carve
            'output':  None,   # Directory to save recovered files
            'maxsize': 10,     # Max file size in MB (safety cap)
            'verbose': False   # Whether to print detailed logs during carving
        }

    # do_set
    # Called when user types: set image data/test.img
    # Splits the input into option name + value and stores it in self.options.
    def do_set(self, line):
        parts = line.strip().split()
        if len(parts) != 2:
            print(f'{RED}  [!] Usage: set <option> <value>{RESET}')
            return
        key, value = parts[0].lower(), parts[1]
        if key not in self.options:
            print(f'{RED}  [!] Unknown option: {key}{RESET}')
            print(f'{DIM_WHITE}    Available options: image, output, maxsize{RESET}')
            return
        # maxsize must be an integer, validate before storing
        if key == 'maxsize':
            try:
                value = int(value)
            except ValueError:
                print(f'{RED}  [!] maxsize must be a number (e.g. set maxsize 20){RESET}')
                return
        if key == 'verbose':
            if value.lower() in ('on', 'true', '1'):
                value = True
            elif value.lower() in ('off', 'false', '0'):
                value = False
            else:
                print(f'{RED}  [!] verbose must be on or off{RESET}')
                return
        self.options[key] = value
        print(f'{BEIGE}  [+] {key} => {value}{RESET}')

    # do_show
    # Called when user types: show options
    # Prints the current values of all configurable options in a table.
    def do_show(self, line):
        if line.strip() != 'options':
            print(f'{RED}  [!] Usage: show options{RESET}')
            return
        print()
        print(f'  {BOLD_WHITE}Option      Value{RESET}')
        print('  ' + '─' * 40)
        for key, val in self.options.items():
            display = str(val) if val is not None else f'{RED}not set{RESET}'
            unit = ' MB' if key == 'maxsize' else ''
            print(f'  {BEIGE_ACCENT}{key:<12}{RESET} {display}{unit}')
        print('  ' + '─' * 40)
        print()

    # do_run
    # Called when user types: run
    # Validates that required options are set then starts the carver.
    def do_run(self, line):
        # Check required options are configured
        if not self.options['image']:
            print(f'{RED}  [!] Image path not set. Use: set image <path>{RESET}')
            return
        if not self.options['output']:
            print(f'{RED}  [!] Output directory not set. Use: set output <path>{RESET}')
            return
        # Confirm the image file actually exists before trying to open it
        if not os.path.isfile(self.options['image']):
            print(f'{RED}  [!] File not found: {self.options["image"]}{RESET}')
            return
        # Apply the maxsize setting to the global MAX_FILE_SIZE constant
        global MAX_FILE_SIZE
        MAX_FILE_SIZE = self.options['maxsize'] * 1024 * 1024
        print()
        print(f'{BLUE}  [*] Starting carver...{RESET}')
        # Call the main carving function with the configured options
        carve_files(self.options['image'], self.options['output'], self.options['verbose'])
        print()

    # do_validate
    # Called when user types: validate
    # Validates every file in the output directory using PIL's verify() method.
    # This checks the internal structure of each recovered file to confirm it
    # is a genuine, uncorrupted image, not a false positive extraction.
    # The output directory must be set first using: set output <path>
    def do_validate(self, line):
        # Check the output option has been set before trying to validate
        if not self.options['output']:
            print(f'{RED}  [!] Output directory not set. Use: set output <path>{RESET}')
            return
        # Check the output directory actually exists on disk
        if not os.path.isdir(self.options['output']):
            print(f'{RED}  [!] Output directory not found: {self.options["output"]}{RESET}')
            print(f'{DIM_WHITE}      Run first to generate recovered files.{RESET}')
            return
        # Get a sorted list of all files in the output directory
        files = sorted(os.listdir(self.options['output']))
        # If the directory is empty there is nothing to validate
        if not files:
            print(f'{YELLOW}  [!] No files found in {self.options["output"]}{RESET}')
            print(f'{DIM_WHITE}      Run the carver first to recover files.{RESET}')
            return
        print()
        print(f'{BLUE}  [*] Validating files in {self.options["output"]}...{RESET}')
        print()
        ok, fail = 0, 0
        # Loop through every file in the output directory
        for fileName in files:
            filePath = os.path.join(self.options['output'], fileName)
            try:
                # Open the file with PIL and verify its internal structure.
                # verify() checks headers and checksums without loading all
                # pixel data into memory, lightweight but thorough enough
                # to catch corrupt or false positive extractions.
                with Image.open(filePath) as img:
                    img.verify()
                print(f'{BEIGE}  [OK]   {fileName}{RESET}')
                ok += 1
            except (IOError, SyntaxError) as e:
                # IOError    = file could not be read at all
                # SyntaxError = file opened but internal structure is corrupt
                print(f'{RED}  [FAIL] {fileName}! {e}{RESET}')
                fail += 1
        # Print the final summary
        print()
        print(f'  {"─" * 40}')
        print(f'{BEIGE}  [+] Valid   : {ok}{RESET}')
        print(f'{RED}  [!] Invalid : {fail}{RESET}')
        print(f'  {"─" * 40}')
        print()

    # do_explain
    # Called when user types: explain jpeg  or  explain png
    # Prints a detailed breakdown of the format : magic bytes, structure,
    # and why the carver searches for what it searches for.
    def do_explain(self, line):
        topic = line.strip().lower()
        if topic == 'jpeg':
            print(f"""
  {BOLD_WHITE}JPEG Format : How the carver finds and recovers it
  {"─" * 55}{RESET}

  {BOLD_WHITE}Header:{RESET} {BEIGE}FF D8 FF{RESET}  {DIM_WHITE}(3 bytes : Start of Image marker){RESET}
  {BOLD_WHITE}Footer:{RESET} {BEIGE}FF D9{RESET}     {DIM_WHITE}(2 bytes : End of Image marker){RESET}

  {BOLD_WHITE}Structure:{RESET}
  {DIM_WHITE}A JPEG is made of markers. Every marker starts with FF
  followed by a type byte, then a 2-byte length field.
  The carver reads the length and jumps forward by exactly
  that many bytes, landing on real markers, never inside
  pixel data where FF D9 can appear by coincidence.{RESET}

  {BOLD_WHITE}Key markers:{RESET}
  {BEIGE}FF D8{RESET}  {DIM_WHITE}Start of Image (SOI) : no length field{RESET}
  {BEIGE}FF E0{RESET}  {DIM_WHITE}JFIF marker : confirms standard JPEG{RESET}
  {BEIGE}FF E1{RESET}  {DIM_WHITE}Exif marker : contains metadata (GPS, camera){RESET}
  {BEIGE}FF DB{RESET}  {DIM_WHITE}Quantization table : compression settings{RESET}
  {BEIGE}FF C0{RESET}  {DIM_WHITE}Start of Frame : image dimensions{RESET}
  {BEIGE}FF DA{RESET}  {DIM_WHITE}Start of Scan : compressed pixel data begins{RESET}
  {BEIGE}FF D9{RESET}  {DIM_WHITE}End of Image (EOI) : real end of file{RESET}

  {BOLD_WHITE}The problem:{RESET}
  {DIM_WHITE}FF D9 can appear inside compressed pixel data by coincidence.
  A naive search terminates the file too early and produces
  a corrupt image. The marker walker solves this by only
  accepting FF D9 after it has walked through the entire
  marker structure and reached the Start of Scan.{RESET}

  {BOLD_WHITE}Try:{RESET} {BEIGE}hexdump output/<recovered_file>.jpg{RESET}
  {DIM_WHITE}You will see FF D8 FF at the start and FF D9 at the end.{RESET}
  {"─" * 55}
            """)
        elif topic == 'png':
            print(f"""
  {BOLD_WHITE}PNG Format : How the carver finds and recovers it
  {"─" * 55}{RESET}

  {BOLD_WHITE}Header:{RESET} {BEIGE}89 50 4E 47 0D 0A 1A 0A{RESET}  {DIM_WHITE}(8 bytes){RESET}
  {BOLD_WHITE}Footer:{RESET} {BEIGE}49 45 4E 44 AE 42 60 82{RESET}  {DIM_WHITE}(8 bytes){RESET}

  {BOLD_WHITE}Structure:{RESET}
  {DIM_WHITE}PNG is chunk-based. Every chunk has a 4-byte length,
  4-byte type, variable data, and a 4-byte CRC checksum.
  The last chunk is always IEND with zero data bytes.
  Because IEND carries no data its CRC is always fixed:
  AE 42 60 82, making the PNG footer perfectly unique.{RESET}

  {BOLD_WHITE}Key chunks:{RESET}
  {BEIGE}IHDR{RESET}  {DIM_WHITE}Image header : dimensions, bit depth, color type{RESET}
  {BEIGE}IDAT{RESET}  {DIM_WHITE}Image data : compressed pixel data (can repeat){RESET}
  {BEIGE}IEND{RESET}  {DIM_WHITE}Image end : always last, always fixed CRC{RESET}

  {BOLD_WHITE}Why PNG carving is more reliable than JPEG:{RESET}
  {DIM_WHITE}The 8-byte footer including the fixed CRC is essentially
  unique in any binary data. False positives are extremely
  rare, no simple footer search fallback is needed.{RESET}

  {BOLD_WHITE}Try:{RESET} {BEIGE}hexdump output/<recovered_file>.png{RESET}
  {DIM_WHITE}You will see 89 50 4E 47 at the start and IEND + CRC at end.{RESET}
  {"─" * 55}
            """)
        else:
            print(f'{RED}  [!] Usage: explain jpeg  or  explain png{RESET}')

    # do_clear
    # Called when user types: clear
    # Clears the terminal screen and reprints the banner.
    def do_clear(self, line):
        os.system('clear')
        print(BANNER)

    # do_exit
    # Called when user types: exit or quit
    # Returning True tells cmd.Cmd to stop the input loop and exit cleanly.
    def do_exit(self, line):
        print(f'{BOLD_WHITE}  [*] Goodbye <3 {RESET}\n')
        return True

    def do_quit(self, line):
        # Alias for exit (both commands do the same thing)
        return self.do_exit(line)

    # do_help
    # Overrides the default cmd.Cmd help to print a clean formatted menu.
    def do_help(self, line):
        print(f"""
  {BOLD_WHITE}Commands:
  ─────────────────────────────────────────────
  {BEIGE}set image <path>      {DIM_WHITE}Set path to disk image
  {BEIGE}set output <path>     {DIM_WHITE}Set output directory
  {BEIGE}set maxsize <MB>      {DIM_WHITE}Set max file size (default: 10)
  {BEIGE}set verbose on/off    {DIM_WHITE}Explain every carving decision
  {BEIGE}show options          {DIM_WHITE}Show current settings
  {BEIGE}run                   {DIM_WHITE}Start carving
  {BEIGE}validate              {DIM_WHITE}Validate recovered files
  {BEIGE}explain jpeg|png      {DIM_WHITE}Explain format structure
  {BEIGE}clear                 {DIM_WHITE}Clear the screen
  {BEIGE}exit                  {DIM_WHITE}Exit filecarver
  {BOLD_WHITE}─────────────────────────────────────────────{RESET}
        """)

    # default
    # Called when the user types something that is not a recognised command.
    # Gives a helpful message instead of crashing silently.
    def default(self, line):
        print(f'{RED}  [!] Unknown command: {line}{RESET}')
        print(f'{DIM_WHITE}    Type \'help\' to see available commands.{RESET}')

    # emptyline
    # Called when the user presses Enter with no input.
    # By default cmd.Cmd repeats the last command, we disable that here
    # so pressing Enter on an empty line does nothing.
    def emptyline(self):
        pass


# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────
# This block only runs when carver.py is executed directly not when it is
# imported as a module by another script.
# os.system('clear') clears the terminal before printing the banner so the
# tool launches cleanly without leftover text from the previous session.
# FileCarverShell().cmdloop() starts the interactive shell and keeps it
# running until the user types exit or presses Ctrl+C.
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    os.system('clear')
    print(BANNER)
    try:
        FileCarverShell().cmdloop()
    except KeyboardInterrupt:
        # Handle Ctrl+C gracefully, print a clean exit message
        # instead of showing an ugly Python traceback
        print(f'\n\n{BOLD_WHITE}  [*] Interrupted. Goodbye :( {RESET}\n')
