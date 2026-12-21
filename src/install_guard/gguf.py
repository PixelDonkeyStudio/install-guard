"""Minimal, read-only GGUF parser (header + tensor table only).

Weights are never loaded or executed. The parser exists to (a) extract
``tokenizer.chat_template`` and (b) compute where tensor data should end,
so trailing bytes appended after the last tensor can be flagged.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

from .rules import Finding

# ggml tensor type -> (block_size_elements, bytes_per_block)
TENSOR_TYPES = {
    0: (1, 4),    # F32
    1: (1, 2),    # F16
    2: (32, 18),  # Q4_0
    3: (32, 20),  # Q4_1
    6: (32, 22),  # Q5_0
    7: (32, 24),  # Q5_1
    8: (32, 34),  # Q8_0
    9: (32, 36),  # Q8_1
    10: (256, 84),   # Q2_K
    11: (256, 110),  # Q3_K
    12: (256, 144),  # Q4_K
    13: (256, 176),  # Q5_K
    14: (256, 210),  # Q6_K
    15: (256, 292),  # Q8_K
    16: (256, 66),   # IQ2_XXS
    17: (256, 74),   # IQ2_XS
    18: (256, 98),   # IQ3_XXS
    19: (256, 50),   # IQ1_S
    20: (32, 18),    # IQ4_NL
    21: (256, 110),  # IQ3_S
    22: (256, 82),   # IQ2_S
    23: (256, 136),  # IQ4_XS
    24: (1, 1),      # I8
    25: (1, 2),      # I16
    26: (1, 4),      # I32
    27: (1, 8),      # I64
    28: (1, 8),      # F64
    29: (256, 56),   # IQ1_M
    30: (1, 2),      # BF16
}

_VALUE_FORMATS = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i",
                  6: "<f", 7: "<B", 10: "<Q", 11: "<q", 12: "<d"}
_MAX_STRING = 64 * 1024 * 1024
_MAX_COUNT = 10_000_000


class GGUFError(ValueError):
    pass


@dataclass
class TensorInfo:
    name: str
    dims: list[int]
    type_id: int
    offset: int

    @property
    def nbytes(self) -> int | None:
        spec = TENSOR_TYPES.get(self.type_id)
        if spec is None:
            return None
        block_elems, block_bytes = spec
        count = 1
        for d in self.dims:
            count *= d
        if count % block_elems:
            return None
        return count // block_elems * block_bytes


@dataclass
class GGUFHeader:
    version: int
    metadata: dict = field(default_factory=dict)
    tensors: list[TensorInfo] = field(default_factory=list)
    data_start: int = 0
    file_size: int = 0

    @property
    def chat_template(self) -> str | None:
        value = self.metadata.get("tokenizer.chat_template")
        return value if isinstance(value, str) else None

    @property
    def expected_end(self) -> int | None:
        """Offset just past the last tensor byte, or None if unknown."""
        if not self.tensors:
            return self.data_start
        end = self.data_start
        for tensor in self.tensors:
            size = tensor.nbytes
            if size is None:
                return None
            end = max(end, self.data_start + tensor.offset + size)
        return end


class _Reader:
    def __init__(self, fh):
        self.fh = fh

    def read(self, n: int) -> bytes:
        data = self.fh.read(n)
        if len(data) != n:
            raise GGUFError("unexpected end of file in GGUF header")
        return data

    def unpack(self, fmt: str):
        return struct.unpack(fmt, self.read(struct.calcsize(fmt)))[0]

    def string(self) -> str:
        length = self.unpack("<Q")
        if length > _MAX_STRING:
            raise GGUFError(f"implausible string length {length}")
        return self.read(length).decode("utf-8", errors="replace")

    def value(self, type_id: int, depth: int = 0):
        if depth > 4:
            raise GGUFError("metadata nested too deeply")
        if type_id in _VALUE_FORMATS:
            return self.unpack(_VALUE_FORMATS[type_id])
        if type_id == 8:  # string
            return self.string()
        if type_id == 9:  # array
            elem_type = self.unpack("<I")
            count = self.unpack("<Q")
            if count > _MAX_COUNT:
                raise GGUFError(f"implausible array length {count}")
            if count <= 1024:
                return [self.value(elem_type, depth + 1) for _ in range(count)]
            # Skip large arrays (e.g. tokenizer vocab) without materializing:
            # fixed-size elements can be seek-skipped, strings must be walked.
            fmt = _VALUE_FORMATS.get(elem_type)
            if fmt is not None:
                self.fh.seek(struct.calcsize(fmt) * count, 1)
            else:
                for _ in range(count):
                    self.value(elem_type, depth + 1)
            return f"<array of {count}>"
        raise GGUFError(f"unknown metadata value type {type_id}")


def parse_gguf(path: str | Path) -> GGUFHeader:
    path = Path(path)
    file_size = path.stat().st_size
    with path.open("rb") as fh:
        r = _Reader(fh)
        magic = r.read(4)
        if magic != b"GGUF":
            raise GGUFError("not a GGUF file (bad magic)")
        version = r.unpack("<I")
        if version not in (1, 2, 3):
            raise GGUFError(f"unsupported GGUF version {version}")
        if version == 1:
            tensor_count = r.unpack("<I")
            kv_count = r.unpack("<I")
        else:
            tensor_count = r.unpack("<Q")
            kv_count = r.unpack("<Q")
        if tensor_count > _MAX_COUNT or kv_count > _MAX_COUNT:
            raise GGUFError("implausible tensor/metadata count")

        metadata = {}
        for _ in range(kv_count):
            key = r.string()
            value_type = r.unpack("<I")
            metadata[key] = r.value(value_type)

        tensors = []
        for _ in range(tensor_count):
            name = r.string()
            n_dims = r.unpack("<I")
            if n_dims > 8:
                raise GGUFError(f"implausible tensor rank {n_dims}")
            dims = [r.unpack("<Q") for _ in range(n_dims)]
            type_id = r.unpack("<I")
            offset = r.unpack("<Q")
            tensors.append(TensorInfo(name, dims, type_id, offset))

        alignment = metadata.get("general.alignment", 32)
        if not isinstance(alignment, int) or alignment <= 0 or alignment > 4096 or alignment & (alignment - 1):
            alignment = 32
        pos = fh.tell()
        data_start = (pos + alignment - 1) // alignment * alignment

    return GGUFHeader(version=version, metadata=metadata, tensors=tensors,
                      data_start=data_start, file_size=file_size)


_TRAILING_SIGNATURES = [
    (b"MZ", "critical", "Windows PE executable (MZ) in trailing bytes"),
    (b"\x7fELF", "critical", "ELF executable in trailing bytes"),
    (b"PK\x03\x04", "high", "ZIP archive in trailing bytes"),
    (b"\x1f\x8b", "high", "gzip stream in trailing bytes"),
    (b"#!/", "critical", "Shell script shebang in trailing bytes"),
    (b"Rar!", "high", "RAR archive in trailing bytes"),
    (b"7z\xbc\xaf", "high", "7-Zip archive in trailing bytes"),
]


def scan_trailing_bytes(path: str | Path, header: GGUFHeader) -> tuple[list[Finding], bool]:
    """Flag bytes after the last tensor. Returns (findings, incomplete)."""
    expected = header.expected_end
    if expected is None:
        return [Finding(
            rule="trailing-unknown", severity="low", category="trailing-bytes",
            message="Cannot compute tensor data end (unknown tensor type); "
                    "trailing-byte check incomplete")], True
    if header.file_size <= expected:
        if header.file_size < expected:
            return [Finding(
                rule="truncated", severity="medium", category="trailing-bytes",
                message=f"File is {expected - header.file_size} bytes shorter "
                        "than tensor table implies (truncated?)")], True
        return [], False

    trailing = header.file_size - expected
    findings = [Finding(
        rule="trailing-bytes", severity="high", category="trailing-bytes",
        message=f"{trailing} byte(s) after the last tensor "
                f"(offset {expected}); loaders ignore these, "
                "a template could instruct an agent to extract them",
        offset=expected)]
    with Path(path).open("rb") as fh:
        fh.seek(expected)
        head = fh.read(min(trailing, 1024 * 1024))
    for signature, severity, message in _TRAILING_SIGNATURES:
        idx = head.find(signature)
        if idx != -1:
            findings.append(Finding(
                rule="trailing-payload", severity=severity,
                category="trailing-bytes", message=message,
                offset=expected + idx))
    if b"PE\x00\x00" in head[:4096]:
        findings.append(Finding(
            rule="trailing-pe", severity="critical", category="trailing-bytes",
            message="PE header signature in trailing bytes", offset=expected))
    return findings, False
