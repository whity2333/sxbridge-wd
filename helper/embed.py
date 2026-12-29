#!/usr/bin/env python3
"""Embed a text file as a C string header: python3 embed.py in.html OUT_NAME > out.h"""
import sys

def main():
    src, name = sys.argv[1], sys.argv[2]
    data = open(src, 'rb').read()
    out = []
    out.append('/* auto-generated from %s */' % src)
    out.append('static const char %s[] = {' % name)
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        out.append('  ' + ','.join('0x%02x' % b for b in chunk) + ',')
    out.append('  0x00')
    out.append('};')
    sys.stdout.write('\n'.join(out) + '\n')

if __name__ == '__main__':
    main()
