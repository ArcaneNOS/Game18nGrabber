#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.parse
import urllib.request
import zlib
from pathlib import Path
from typing import Dict, Iterable, List, Optional

def _read_text(path: Path, encoding: str) -> str:
    data = path.read_bytes()
    try:
        return data.decode(encoding)
    except UnicodeDecodeError:
        return data.decode("latin-1", errors="replace")

def _http_get(url: str) -> bytes:
    with urllib.request.urlopen(url) as response:
        return response.read()

def _sha1_file(path: Path) -> str:
    sha1 = hashlib.sha1()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            sha1.update(chunk)
    return sha1.hexdigest()

def download_manifest(locale: str) -> dict:
    url = (
        "https://spark.gameforge.com/api/v1/patching/download/latest/nostale/default"
        f"?locale={urllib.parse.quote(locale)}&architecture=x64&branchToken"
    )
    return json.loads(_http_get(url).decode("utf-8"))

def _normalize_entry(entry: dict) -> dict:
    lowered = {str(k).lower(): v for k, v in entry.items()}
    return {
        "file": lowered.get("file"),
        "path": lowered.get("path"),
        "folder": bool(lowered.get("folder", False)),
        "sha1": lowered.get("sha1"),
    }

def download_entry(entry: dict, output_dir: Path) -> Optional[Path]:
    if entry["folder"]:
        output_dir.joinpath(entry["file"].replace("\\", os.sep).replace("/", os.sep)).mkdir(
            parents=True,
            exist_ok=True,
        )
        return None

    rel_path = entry["file"].replace("\\", os.sep).replace("/", os.sep)
    file_path = output_dir.joinpath(rel_path)

    if file_path.exists() and entry.get("sha1"):
        if _sha1_file(file_path) == str(entry["sha1"]).lower():
            return file_path

    file_path.parent.mkdir(parents=True, exist_ok=True)
    payload = _http_get("http://patches.gameforge.com/" + entry["path"])
    file_path.write_bytes(payload)
    return file_path

def _write_extracted_file(
    file_name: str,
    content: bytes,
    nos_file: Path,
    output_dir: Path,
    rename: bool,
) -> Path:
    if rename and "." in file_name:
        name = file_name[: file_name.index(".")]
        ext = file_name[file_name.index(".") :]
        suffix = nos_file.name[nos_file.name.rfind("_") : nos_file.name.rfind("_") + 3]
        output_name = f"{name}{suffix}{ext}"
    else:
        output_name = file_name

    dest = output_dir.joinpath(output_name)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(content)
    return dest

def _decompress(data: bytes) -> bytes:
    try:
        return zlib.decompress(data)
    except zlib.error:
        return zlib.decompress(data, -15)

def _decrypt_dat(data: bytes) -> bytes:
    cryptoarray = [0x00, 0x20, 0x2D, 0x2E, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x0A, 0x00,]
    decrypted: List[int] = []
    index = 0
    while index < len(data):
        current = data[index]
        index += 1
        if current == 0xFF:
            decrypted.append(0x0D)
            continue

        validate = current & 0x7F
        if current & 0x80:
            while validate > 0:
                if index >= len(data):
                    break
                current = data[index]
                index += 1
                first = cryptoarray[(current & 0xF0) >> 4]
                decrypted.append(first)
                if validate <= 1:
                    break
                second = cryptoarray[current & 0x0F]
                if not bool(second):
                    break
                decrypted.append(second)
                validate -= 2
        else:
            while validate > 0:
                if index >= len(data):
                    break
                current = data[index]
                index += 1
                decrypted.append(current ^ 0x33)
                validate -= 1

    return bytes(decrypted)

def extract_nos_file(nos_path: Path, output_dir: Path, rename: bool) -> List[Path]:
    data = nos_path.read_bytes()
    extracted: List[Path] = []

    if data[:7] == b"NT Data":
        current = 16
        file_amount = int.from_bytes(data[current : current + 4], "little")
        current += 5
        for _ in range(file_amount):
            _file_id = int.from_bytes(data[current : current + 4], "little")
            current += 4
            offset = int.from_bytes(data[current : current + 4], "little")
            current += 4
            previous = current + 4
            current = offset + 4
            data_size = int.from_bytes(data[current : current + 4], "little")
            current += 4
            compressed_size = int.from_bytes(data[current : current + 4], "little")
            current += 5
            chunk = data[current : current + data_size + compressed_size]
            current = previous
            decompressed = _decompress(chunk)
            extracted.append(_write_extracted_file(str(_file_id), decompressed, nos_path, output_dir, rename))
    else:
        file_amount = int.from_bytes(data[:4], "little")
        current = 4
        for _ in range(file_amount):
            current += 4
            name_size = int.from_bytes(data[current : current + 4], "little")
            current += 4
            name_bytes = data[current : current + name_size]
            file_name = name_bytes.decode("ascii", errors="ignore")
            current += name_size + 4
            file_size = int.from_bytes(data[current : current + 4], "little")
            current += 4
            file_content = data[current : current + file_size]
            current += file_size
            decrypted = _decrypt_dat(file_content)
            extracted.append(_write_extracted_file(file_name, decrypted, nos_path, output_dir, rename))

    return extracted

def parse_conststring(path: Path, encoding: str) -> Dict[int, str]:
    text = _read_text(path, encoding)
    entries: Dict[int, str] = {}
    for line in text.split("\r"):
        parts = line.split("\v")
        if len(parts) <= 1:
            continue
        try:
            raw_id = int(parts[0])
        except ValueError:
            continue
        if raw_id < 10000:
            continue
        key = raw_id - 10000
        if key in entries and entries[key] != parts[1]:
            raise ValueError(f"Duplicate key {key} with different values")
        entries[key] = parts[1]
    return entries

def _extract_enum_block(source: str, enum_name: str) -> str:
    match = re.search(rf"\benum\s+{re.escape(enum_name)}\b", source)
    if not match:
        raise ValueError(f"Enum {enum_name} not found in {enum_name} file")
    brace_start = source.find("{", match.end())
    if brace_start == -1:
        raise ValueError(f"Enum {enum_name} opening brace not found")
    depth = 0
    for index in range(brace_start, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[brace_start + 1 : index]
    raise ValueError(f"Enum {enum_name} closing brace not found")

def parse_enum_values(path: Path, enum_name: str) -> Dict[int, str]:
    text = _read_text(path, "utf-8")
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    block = _extract_enum_block(text, enum_name)
    value_map: Dict[int, str] = {}

    for line in block.splitlines():
        line = line.strip()
        if not line or line.startswith("["):
            continue
        if "//" in line:
            line = line.split("//", 1)[0].strip()
        if not line:
            continue
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^,]+)", line)
        if not match:
            continue
        name, value = match.groups()
        num_match = re.search(r"[-+]?(?:0x[0-9A-Fa-f]+|\d+)", value)
        if not num_match:
            continue
        numeric = int(num_match.group(0), 0)
        value_map.setdefault(numeric, name)

    if not value_map:
        raise ValueError(f"No values parsed for enum {enum_name}")

    return value_map

def build_output(strings: Dict[int, str], enum_values: Dict[int, str], namespace: str,) -> str:
    lines: List[str] = []
    lines.append(f"namespace {namespace};")
    lines.append("")
    lines.append("public enum Game18NConstString : short")
    lines.append("{")

    used_names = set(enum_values.values())
    for key in sorted(strings.keys()):
        if key in enum_values:
            name = enum_values[key]
        else:
            name = _build_missing_name(strings[key], key, used_names)
        used_names.add(name)
        lines.append("    // <summary>")
        lines.append(f"    // {strings[key]}")
        lines.append("    // <summary>")
        lines.append(f"    {name} = {key},")

    lines.append("}")

    return "\n".join(lines)

def find_conststring(entries: List[dict], name: str) -> dict:
    name_norm = name.replace("\\", "/")
    for entry in entries:
        entry_file = str(entry.get("file", "")).replace("\\", "/")
        if entry_file == name_norm:
            return entry
    raise ValueError(f"Entry {name} not found in manifest")

def _build_missing_name(text: str, key: int, used_names: set) -> str:
    base = _sanitize_identifier(text)
    if not base:
        base = f"ConstString_{key}"
    if len(base) > 80:
        base = base[:80]
    name = base
    suffix = 1
    while name in used_names:
        name = f"{base}_{suffix}"
        suffix += 1
    return name

def _sanitize_identifier(text: str) -> str:
    cleaned = re.sub(r"%[sd]", " ", text)
    cleaned = re.sub(r"\{\d+\}", " ", cleaned)
    cleaned = re.sub(r"[^A-Za-z0-9]+", " ", cleaned)
    words = [word for word in cleaned.strip().split() if word]
    if not words:
        return ""
    name = "".join(word[:1].upper() + word[1:].lower() for word in words)
    if not re.match(r"[A-Za-z_]", name[:1]):
        name = "_" + name
    if name in _CSHARP_KEYWORDS:
        name += "_"
    return name

_CSHARP_KEYWORDS = {
    "abstract",
    "as",
    "base",
    "bool",
    "break",
    "byte",
    "case",
    "catch",
    "char",
    "checked",
    "class",
    "const",
    "continue",
    "decimal",
    "default",
    "delegate",
    "do",
    "double",
    "else",
    "enum",
    "event",
    "explicit",
    "extern",
    "false",
    "finally",
    "fixed",
    "float",
    "for",
    "foreach",
    "goto",
    "if",
    "implicit",
    "in",
    "int",
    "interface",
    "internal",
    "is",
    "lock",
    "long",
    "namespace",
    "new",
    "null",
    "object",
    "operator",
    "out",
    "override",
    "params",
    "private",
    "protected",
    "public",
    "readonly",
    "ref",
    "return",
    "sbyte",
    "sealed",
    "short",
    "sizeof",
    "stackalloc",
    "static",
    "string",
    "struct",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "typeof",
    "uint",
    "ulong",
    "unchecked",
    "unsafe",
    "ushort",
    "using",
    "virtual",
    "void",
    "volatile",
    "while",
}

def _walk_limited(root: Path, max_depth: int) -> Iterable[Path]:
    root = root.resolve()
    skip_dirs = {
        ".git",
        ".svn",
        ".hg",
        "__pycache__",
        ".venv",
        "node_modules",
        "bin",
        "obj",
        "packages",
        ".idea",
        ".vs",
    }
    for dirpath, dirnames, filenames in os.walk(root):
        rel_parts = Path(dirpath).relative_to(root).parts
        if len(rel_parts) > max_depth:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for filename in filenames:
            yield Path(dirpath) / filename

def _find_enum_file(start_dir: Path) -> Optional[Path]:
    env_path = os.environ.get("GAME18N_ENUM_FILE")
    if env_path:
        candidate = Path(env_path).expanduser()
        if candidate.is_file():
            return candidate

    direct_candidates = [
        start_dir / "Game18NConstString.cs",
        start_dir / "Game18NConstString.verified.cs",
    ]
    for candidate in direct_candidates:
        if candidate.is_file():
            return candidate

    for root in [start_dir] + list(start_dir.parents)[:2]:
        for candidate in _walk_limited(root, max_depth=6):
            if candidate.name in ("Game18NConstString.cs", "Game18NConstString.verified.cs"):
                return candidate

    return None

def _find_local_conststring(workdir: Path) -> Optional[Path]:
    candidates = [
        workdir / "parser" / "conststring_UK.dat",
        workdir / "parser" / "conststring_uk.dat",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None

def _find_local_nos_file(workdir: Path) -> Optional[Path]:
    candidate = workdir / "NostaleData" / "NScliData_UK.NOS"
    if candidate.is_file():
        return candidate
    return None

def main() -> int:
    parser = argparse.ArgumentParser(description="Generate WingsAPI Game18N enum docs.")
    parser.add_argument(
        "--enum-file",
        type=Path,
        help=(
            "Path to Game18NConstString enum file. "
            "If omitted, the script searches nearby folders or uses GAME18N_ENUM_FILE."
        ),
    )
    parser.add_argument("--output", type=Path, default=Path("Game18NConstString.generated.cs"))
    parser.add_argument("--namespace", default="WingsAPI.Packets.Enums.Chat")
    parser.add_argument("--locale", default="EN")
    parser.add_argument("--conststring", type=Path, help="Use a local conststring file instead of downloading")
    parser.add_argument("--workdir", type=Path, default=Path("output"))
    parser.add_argument("--encoding", default="utf-8")
    args = parser.parse_args()

    enum_file = args.enum_file
    if enum_file is None:
        enum_file = _find_enum_file(Path.cwd())
    if enum_file is None or not enum_file.is_file():
        sys.stderr.write(
            "Could not locate Game18NConstString.cs. "
            "Pass --enum-file or set GAME18N_ENUM_FILE.\n"
        )
        return 2

    conststring_path: Path
    if args.conststring:
        conststring_path = args.conststring
    else:
        local_conststring = _find_local_conststring(args.workdir)
        if local_conststring:
            conststring_path = local_conststring
        else:
            local_nos = _find_local_nos_file(args.workdir)
            if local_nos:
                extracted_dir = args.workdir / "parser"
                extracted = extract_nos_file(local_nos, extracted_dir, rename=True)
                const_candidates = [
                    path for path in extracted if path.name.lower() == "conststring_uk.dat"
                ]
                if not const_candidates:
                    conststring_path = extracted_dir / "conststring_UK.dat"
                else:
                    conststring_path = const_candidates[0]
            else:
                manifest = download_manifest(args.locale)
                entries = [_normalize_entry(entry) for entry in manifest.get("entries", [])]
                target = find_conststring(entries, "NostaleData/NScliData_UK.NOS")
                nos_path = download_entry(target, args.workdir)
                if nos_path is None:
                    raise ValueError("Failed to download NScliData_UK.NOS")
                extracted_dir = args.workdir / "parser"
                extracted = extract_nos_file(nos_path, extracted_dir, rename=True)
                const_candidates = [
                    path for path in extracted if path.name.lower() == "conststring_uk.dat"
                ]
                if not const_candidates:
                    conststring_path = extracted_dir / "conststring_UK.dat"
                else:
                    conststring_path = const_candidates[0]

    strings = parse_conststring(conststring_path, args.encoding)
    enum_values = parse_enum_values(enum_file, "Game18NConstString")
    output = build_output(strings, enum_values, args.namespace)

    args.output.write_text(output, encoding="utf-8")

    return 0

if __name__ == "__main__":
    raise SystemExit(main())
