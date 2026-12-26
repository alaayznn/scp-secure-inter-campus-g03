#!/usr/bin/env python3
"""Small hexdump-compatible helper for testssl's two required formats."""
import re
import sys
from pathlib import Path


def source(args):
    paths = [arg for arg in args if not arg.startswith('-') and arg not in ('-e',)]
    return Path(paths[-1]).read_bytes() if paths else sys.stdin.buffer.read()


def main():
    args = sys.argv[1:]
    if '-C' in args:
        data = source(args)
        for offset in range(0, len(data), 16):
            chunk = data[offset:offset + 16]
            left = ' '.join(f'{byte:02x}' for byte in chunk[:8])
            right = ' '.join(f'{byte:02x}' for byte in chunk[8:])
            hexpart = left.ljust(23) + ('  ' + right if right else '')
            ascii_part = ''.join(chr(byte) if 32 <= byte < 127 else '.' for byte in chunk)
            print(f'{offset:08x}  {hexpart:<48}  |{ascii_part:<16}|')
        print(f'{len(data):08x}')
        return
    index = next((i for i, arg in enumerate(args) if arg in ('-e','-ve')), None)
    if index is None:
        raise SystemExit('supported forms: hexdump -v -e FORMAT [FILE], hexdump -C FILE')
    fmt = args[index + 1]
    match = re.search(r'(\d+)/1\s+"%0?2([xX])([^"%]*)"', fmt)
    if not match:
        raise SystemExit('unsupported hexdump format')
    width = int(match.group(1))
    upper = match.group(2) == 'X'
    suffix = match.group(3)
    quoted = re.findall(r'"((?:[^"\\]|\\.)*)"', fmt)
    trailer = quoted[1].replace('\\n','\n').replace('\\t','\t') if len(quoted) > 1 else ''
    data = source(args[index + 2:])
    for offset in range(0, len(data), width):
        values = data[offset:offset + width]
        output = ''.join((f'{value:02X}' if upper else f'{value:02x}') + suffix for value in values)
        sys.stdout.write(output + (trailer if trailer else '\n'))


if __name__ == '__main__':
    main()
