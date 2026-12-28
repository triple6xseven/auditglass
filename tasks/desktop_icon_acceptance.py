"""Verify the desktop Windows EXE's embedded icon group without running it."""
import pathlib
import struct
import sys

raw = pathlib.Path(sys.argv[1]).read_bytes()
assert raw[:2] == b'MZ'
pe = struct.unpack_from('<I', raw, 0x3c)[0]
assert raw[pe:pe+4] == b'PE\0\0'
sections = struct.unpack_from('<H', raw, pe+6)[0]
size = struct.unpack_from('<H', raw, pe+20)[0]
optional = pe+24
magic = struct.unpack_from('<H', raw, optional)[0]
assert magic in (0x10b, 0x20b)
directory = optional + (96 if magic == 0x10b else 112)
rva, _ = struct.unpack_from('<II', raw, directory+16)
assert rva != 0

def offset_for(address):
    for i in range(sections):
        at = optional + size + 40*i
        virtual_size, start, file_size, pointer = struct.unpack_from('<IIII', raw, at+8)
        if start <= address < start + max(virtual_size, file_size):
            delta = address-start
            assert delta < file_size
            return pointer+delta
    raise AssertionError('resource RVA not in a section')

root = offset_for(rva)

def entries(offset):
    named, ids = struct.unpack_from('<HH', raw, root+offset+12)
    assert named+ids <= 4096
    return [struct.unpack_from('<II', raw, root+offset+16+8*i) for i in range(named+ids)]


def child(offset, key):
    for name, value in entries(offset):
        if name == key:
            assert value & 0x80000000
            return value & 0x7fffffff
    raise AssertionError('missing numbered resource directory')


def payload(kind, name):
    langs = child(child(0, kind), name)
    languages = entries(langs)
    assert languages
    entry = languages[0][1]
    assert not entry & 0x80000000
    address, length = struct.unpack_from('<II', raw, root+entry)
    at = offset_for(address)
    assert at+length <= len(raw)
    return raw[at:at+length]


group = payload(14, 1)
reserved, kind, count = struct.unpack_from('<HHH', group)
assert (reserved, kind, count) == (0, 1, 7)
sizes = []
for i in range(count):
    w, h, _, _, _, _, length, icon_id = struct.unpack_from('<BBBBHHIH', group, 6+14*i)
    w, h = w or 256, h or 256
    data = payload(3, icon_id)
    assert len(data) == length and data[:8] == b'\x89PNG\r\n\x1a\n'
    assert struct.unpack_from('>II', data, 16) == (w, h)
    sizes.append((w, h))
assert set(sizes) == {(x, x) for x in (16, 24, 32, 48, 64, 128, 256)}
print('Packaged desktop RT_GROUP_ICON: 7/7 PNG sizes verified')
