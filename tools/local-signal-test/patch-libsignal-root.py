"""Local test-only patch for the locally cached libsignal-android AAR.

Rewrites the staging endpoints and embedded root certificates inside both
libsignal_jni.so and libsignal_jni_testing.so for every ABI so a playStagingDebug
build talks to the public self-hosted Signal-Server over HTTPS domains only:

  grpc.chat.staging.signal.org -> grpc.signal.memorylong.com
  cdsi.staging.signal.org      -> signal.memorylong.com
  svr2.staging.signal.org      -> signal.memorylong.com
  svrb.staging.signal.org      -> signal.memorylong.com

The embedded Signal RSA and ML-DSA-87 root certificate slots are replaced with
the MemoryLong Local Root CA DER certificate (the local test Signal-Server's TLS
chain is leaf + this root). All Rust string slices and certificate byte
slices store their length separately in .data.rel.ro, so every relocation
pointing at a patched object has its length field updated too. Relocations are
read from both Android packed APS2 sections and regular SHT_RELA/SHT_REL tables,
on 32-bit and 64-bit ELF.

This is for local testing only. By default it writes the patched AAR into the
project-local Maven repository under tools/local-signal-test/patched-m2, which
staging builds resolve via settings.gradle.kts; production variants keep using
the original artifact. The patched AAR and .module hashes are listed as
<also-trust> entries in gradle/verification-metadata.xml, so dependency
verification stays enabled.

Prerequisites (project-local, not committed):
  tools/local-signal-test/inputs/libsignal-android-0.109.2.orig.aar
      pristine AAR backup
  tools/local-signal-test/inputs/signal.cer
      original RSA root (1503 bytes)
  tools/local-signal-test/inputs/signal-mldsa-87.cer
      original ML-DSA-87 root (7641 bytes)
  tools/local-signal-test/inputs/memorylong-root-ca.der
      MemoryLong Local Root CA DER (889 bytes, copied from
      Signal-Server deploy/tls/)
"""
import argparse
import hashlib
import os
import struct
import sys
import zipfile

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
AAR = os.path.join(
    PROJECT_ROOT,
    "tools",
    "local-signal-test",
    "patched-m2",
    "org",
    "signal",
    "libsignal-android",
    "0.109.2",
    "libsignal-android-0.109.2.aar",
)
INPUTS_DIR = os.path.join(PROJECT_ROOT, "tools", "local-signal-test", "inputs")
BACKUP = os.path.join(INPUTS_DIR, "libsignal-android-0.109.2.orig.aar")
ORIGINAL_AAR_SHA256 = "7530b95a46c3f47ecee1e5024fe08b235cd58759478b95ddd14a33dba3f1eb68"

OLD_RSA_CERT = os.path.join(INPUTS_DIR, "signal.cer")
OLD_MLDSA_CERT = os.path.join(INPUTS_DIR, "signal-mldsa-87.cer")
LOCAL_ROOT_CERT = os.path.join(INPUTS_DIR, "memorylong-root-ca.der")

HOSTNAME_MAP = {
    b"grpc.chat.staging.signal.org": b"grpc.signal.memorylong.com",
    b"cdsi.staging.signal.org": b"signal.memorylong.com",
    b"svr2.staging.signal.org": b"signal.memorylong.com",
    b"svrb.staging.signal.org": b"signal.memorylong.com",
}

NATIVE_LIB_NAMES = {"libsignal_jni.so", "libsignal_jni_testing.so"}
EXPECTED_LIB_COUNT = 8

# ELF e_machine -> R_*_RELATIVE relocation type.
RELATIVE_RELOC_TYPES = {
    3: 8,       # EM_386, R_386_RELATIVE
    40: 23,     # EM_ARM, R_ARM_RELATIVE
    62: 8,      # EM_X86_64, R_X86_64_RELATIVE
    183: 1027,  # EM_AARCH64, R_AARCH64_RELATIVE
}

SHT_RELA = 4
SHT_REL = 9
SHT_ANDROID_REL = 0x60000001
SHT_ANDROID_RELA = 0x60000002
SHF_ALLOC = 0x2


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_sleb(data, pos):
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7f) << shift
        shift += 7
        if not (b & 0x80):
            if b & 0x40:
                result -= 1 << shift
            return result, pos


def parse_aps2(blob):
    if blob[:4] != b"APS2":
        raise ValueError("bad packed relocation magic")
    pos = 4
    count, pos = read_sleb(blob, pos)
    initial_offset, pos = read_sleb(blob, pos)
    relocs = []
    current_offset = initial_offset
    current_addend = 0
    while len(relocs) < count:
        group_size, pos = read_sleb(blob, pos)
        flags, pos = read_sleb(blob, pos)
        grouped_offset = None
        grouped_info = None
        grouped_addend = None
        if flags & 2:  # RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG
            grouped_offset, pos = read_sleb(blob, pos)
        if flags & 1:  # RELOCATION_GROUPED_BY_INFO_FLAG
            grouped_info, pos = read_sleb(blob, pos)
        if (flags & 8) and (flags & 4):  # HAS_ADDEND and GROUPED_BY_ADDEND
            grouped_addend, pos = read_sleb(blob, pos)
        for _ in range(group_size):
            if grouped_offset is not None:
                offset_delta = grouped_offset
            else:
                offset_delta, pos = read_sleb(blob, pos)
            current_offset += offset_delta
            if grouped_info is not None:
                info = grouped_info
            else:
                info, pos = read_sleb(blob, pos)
            if flags & 8:  # RELOCATION_GROUP_HAS_ADDEND_FLAG
                if grouped_addend is not None:
                    current_addend += grouped_addend
                else:
                    addend_delta, pos = read_sleb(blob, pos)
                    current_addend += addend_delta
                addend = current_addend
            else:
                addend = 0
            relocs.append((current_offset, info, addend))
    if pos != len(blob):
        raise ValueError(f"packed relocation parse ended at {pos}, expected {len(blob)}")
    return relocs


class Elf:
    def __init__(self, data):
        if data[:4] != b"\x7fELF" or data[5] != 1:
            raise ValueError("not a little-endian ELF")
        self.data = data
        self.bits = 64 if data[4] == 2 else (32 if data[4] == 1 else 0)
        if not self.bits:
            raise ValueError("unsupported ELF class")
        self.wordsize = self.bits // 8
        self.word_fmt = "<Q" if self.bits == 64 else "<I"
        self.word_mask = (1 << self.bits) - 1
        self.machine = struct.unpack_from("<H", data, 0x12)[0]
        if self.bits == 64:
            shoff = struct.unpack_from("<Q", data, 0x28)[0]
            shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3a)
            fmt = "<IIQQQQIIQQ"
            expected_size = 64
        else:
            shoff = struct.unpack_from("<I", data, 0x20)[0]
            shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x2e)
            fmt = "<IIIIIIIIII"
            expected_size = 40
        if shentsize != expected_size:
            raise ValueError(f"unexpected section header size {shentsize}")
        keys = ["name_off", "type", "flags", "addr", "offset", "size", "link", "info", "align", "entsize"]
        self.sections = []
        for i in range(shnum):
            values = struct.unpack_from(fmt, data, shoff + i * shentsize)
            section = dict(zip(keys, values))
            self.sections.append(section)
        strtab = self.sections[shstrndx]
        names = data[strtab["offset"]:strtab["offset"] + strtab["size"]]
        for section in self.sections:
            end = names.find(b"\0", section["name_off"])
            section["name"] = names[section["name_off"]:end].decode("utf-8", "replace")

    def va_to_file_offset(self, va):
        for section in self.sections:
            if not (section["flags"] & SHF_ALLOC):
                continue
            if section["addr"] and section["addr"] <= va < section["addr"] + section["size"]:
                return section["offset"] + (va - section["addr"]), section
        return None, None

    def file_offset_to_va(self, offset):
        for section in self.sections:
            if not (section["flags"] & SHF_ALLOC):
                continue
            if section["offset"] <= offset < section["offset"] + section["size"]:
                return section["addr"] + (offset - section["offset"]), section
        return None, None


def decode_reloc_info(info, bits):
    if bits == 64:
        return info & 0xffffffff, info >> 32
    return info & 0xff, info >> 8


def read_relocations(elf, data):
    """Return (slot_va, r_type, r_sym, addend or None, is_rela) for .rel*.dyn."""
    result = []
    for section in elf.sections:
        if section["name"] not in (".rela.dyn", ".rel.dyn"):
            continue
        blob = data[section["offset"]:section["offset"] + section["size"]]
        sh_type = section["type"]
        is_rela = sh_type in (SHT_RELA, SHT_ANDROID_RELA)
        if blob[:4] == b"APS2":
            for offset, info, addend in parse_aps2(blob):
                r_type, r_sym = decode_reloc_info(info, elf.bits)
                result.append((offset, r_type, r_sym, addend if is_rela else None, is_rela))
        elif sh_type in (SHT_RELA, SHT_REL):
            if elf.bits == 64:
                entry_fmt, entry_size = ("<QQq" if sh_type == SHT_RELA else "<QQ"), 24 if sh_type == SHT_RELA else 16
            else:
                entry_fmt, entry_size = ("<IIi" if sh_type == SHT_RELA else "<II"), 12 if sh_type == SHT_RELA else 8
            actual_size = section["entsize"] or entry_size
            if actual_size != entry_size:
                raise ValueError(f"{section['name']}: unexpected entsize {actual_size}")
            for pos in range(0, len(blob), entry_size):
                if sh_type == SHT_RELA:
                    offset, info, addend = struct.unpack_from(entry_fmt, blob, pos)
                else:
                    offset, info = struct.unpack_from(entry_fmt, blob, pos)
                    addend = None
                r_type, r_sym = decode_reloc_info(info, elf.bits)
                result.append((offset, r_type, r_sym, addend & elf.word_mask if addend is not None else None, is_rela))
        else:
            raise ValueError(f"{section['name']}: unsupported relocation section type {sh_type:#x}")
    return result


def find_alloc_occurrences(elf, data, needle):
    occurrences = []
    pos = 0
    while True:
        found = data.find(needle, pos)
        if found < 0:
            break
        va, section = elf.file_offset_to_va(found)
        if section is not None and found + len(needle) <= section["offset"] + section["size"]:
            occurrences.append((found, va))
        pos = found + 1
    return occurrences


def patch_pointed_slice(elf, data, old_bytes, new_bytes, refs_by_target, label):
    if len(new_bytes) > len(old_bytes):
        raise ValueError(f"{label}: replacement is longer than the original")
    occurrences = find_alloc_occurrences(elf, data, old_bytes)
    if len(occurrences) != 1:
        raise ValueError(f"{label}: expected 1 allocated occurrence, found {len(occurrences)}")
    file_offset, va = occurrences[0]
    refs = refs_by_target.get(va, [])
    unique_slots = sorted({slot_fo for _, slot_fo in refs})
    if not unique_slots:
        raise ValueError(f"{label}: no relocation points at VA {va:#x}")
    for slot_fo in unique_slots:
        length_fo = slot_fo + elf.wordsize
        old_length = struct.unpack_from(elf.word_fmt, data, length_fo)[0]
        if old_length != len(old_bytes):
            raise ValueError(
                f"{label}: slice length at {length_fo:#x} is {old_length}, expected {len(old_bytes)}"
            )
        struct.pack_into(elf.word_fmt, data, length_fo, len(new_bytes))
    padding = len(old_bytes) - len(new_bytes)
    data[file_offset:file_offset + len(old_bytes)] = new_bytes + b"\0" * padding
    print(
        f"    {label}: {len(old_bytes)} -> {len(new_bytes)} bytes, "
        f"updated {len(unique_slots)} slice length field(s)"
    )


def patch_library(entry_name, data, cert_replacements):
    data = bytearray(data)
    elf = Elf(data)
    if elf.machine not in RELATIVE_RELOC_TYPES:
        raise ValueError(f"{entry_name}: unsupported ELF machine {elf.machine}")
    relative_type = RELATIVE_RELOC_TYPES[elf.machine]

    relocations = read_relocations(elf, data)
    refs_by_target = {}
    for slot_va, r_type, r_sym, addend, is_rela in relocations:
        if r_type != relative_type or r_sym != 0:
            continue
        slot_fo, _ = elf.va_to_file_offset(slot_va)
        if slot_fo is None:
            continue
        if is_rela:
            target_va = addend & elf.word_mask
        else:
            target_va = struct.unpack_from(elf.word_fmt, data, slot_fo)[0]
        refs_by_target.setdefault(target_va, []).append((slot_va, slot_fo))

    print(f"  {entry_name} (ELF{elf.bits}, machine {elf.machine}, {len(relocations)} relocations)")
    for old, new in HOSTNAME_MAP.items():
        patch_pointed_slice(elf, data, old, new, refs_by_target, f"host {old.decode()} -> {new.decode()}")
    for cert_label, old_cert, new_cert in cert_replacements:
        patch_pointed_slice(elf, data, old_cert, new_cert, refs_by_target, f"root {cert_label}")

    for old in HOSTNAME_MAP:
        if bytes(old) in data:
            raise ValueError(f"{entry_name}: old hostname still present: {old!r}")
    for cert_label, old_cert, _ in cert_replacements:
        if old_cert in data:
            raise ValueError(f"{entry_name}: old {cert_label} certificate still present")
    return bytes(data)


def copy_zip_info(info):
    zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
    zi.compress_type = info.compress_type
    zi.external_attr = info.external_attr
    zi.internal_attr = info.internal_attr
    zi.create_system = info.create_system
    zi.comment = info.comment
    zi.extra = info.extra
    return zi


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=AAR, help="output AAR path (default: project-local patched-m2 AAR)")
    parser.add_argument("--backup", default=BACKUP, help="pristine AAR backup path")
    args = parser.parse_args()

    if not os.path.exists(args.backup):
        sys.exit(f"pristine AAR backup not found: {args.backup}")
    backup_hash = sha256_file(args.backup)
    if backup_hash != ORIGINAL_AAR_SHA256:
        sys.exit(f"backup AAR sha256 mismatch: {backup_hash} != {ORIGINAL_AAR_SHA256}")

    try:
        old_rsa = open(OLD_RSA_CERT, "rb").read()
        old_mldsa = open(OLD_MLDSA_CERT, "rb").read()
        new_root = open(LOCAL_ROOT_CERT, "rb").read()
    except OSError as e:
        sys.exit(f"missing certificate input: {e}")
    if (len(old_rsa), len(old_mldsa), len(new_root)) != (1503, 7641, 889):
        sys.exit(
            "unexpected certificate sizes: "
            f"rsa={len(old_rsa)} mldsa={len(old_mldsa)} "
            f"local_root={len(new_root)}"
        )
    cert_replacements = [
        ("RSA", old_rsa, new_root),
        ("ML-DSA-87", old_mldsa, new_root),
    ]

    tmp_path = args.output + ".patched"
    patched_entries = []
    with zipfile.ZipFile(args.backup, "r") as zin, zipfile.ZipFile(tmp_path, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            base_name = info.filename.rsplit("/", 1)[-1]
            if base_name in NATIVE_LIB_NAMES:
                data = patch_library(info.filename, data, cert_replacements)
                patched_entries.append(info.filename)
            zout.writestr(copy_zip_info(info), data)

    if len(patched_entries) != EXPECTED_LIB_COUNT:
        os.remove(tmp_path)
        sys.exit(f"expected {EXPECTED_LIB_COUNT} native libraries, patched {len(patched_entries)}")

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    os.replace(tmp_path, args.output)
    print(f"patched {len(patched_entries)} native libraries")
    print(f"output: {args.output}")
    print(f"sha256: {sha256_file(args.output)}")


if __name__ == "__main__":
    main()
