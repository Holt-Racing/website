#!/usr/bin/env python3
"""Encrypt a static web app so a public static host can serve it behind a password.

    python3 encrypt.py --src APP_DIR --out OUTPUT_DIR --password-file FILE

APP_DIR holds a self-contained index.html plus the files it loads through
window.SITE. OUTPUT_DIR receives the password page (copied from ./gate), the
public key-derivation parameters (p.json), the encrypted manifest (m.bin) and
one encrypted blob per distinct file (b/<random>.bin). Nothing readable about
the app is written.

Re-running with the same password keeps the salt, so devices that remembered
the key keep working, and leaves unchanged files' blobs untouched. A different
password re-keys everything under a new salt. After every run the output is
checked for leaks; --check-only runs that check alone. See README.md.
"""

from __future__ import annotations

import argparse
import base64
import fnmatch
import hashlib
import json
import mimetypes
import os
import re
import secrets
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # pragma: no cover - environment guard
    sys.exit("encrypt.py needs the 'cryptography' package: python3 -m pip install cryptography")

HERE = Path(__file__).resolve().parent
GATE_DIR = HERE / "gate"

FORMAT = 1
ITERATIONS = 600_000
SALT_BYTES = 16
IV_BYTES = 12
TAG_BYTES = 16
KEY_BYTES = 32
PARAMS_FILE = "p.json"
MANIFEST_FILE = "m.bin"
BLOB_DIR = "b"
BLOB_NAME = re.compile(r"^[0-9a-f]{32}\.bin$")
PARAMS_KEYS = {"v", "kdf", "iter", "salt", "cipher"}
SKIP_NAMES = {"Thumbs.db", "desktop.ini", "__pycache__", "__MACOSX"}
GITHUB_WARN_BYTES = 50 * 1024 * 1024
GITHUB_LIMIT_BYTES = 100 * 1024 * 1024

MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json",
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
    ".xml": "application/xml",
    ".svg": "image/svg+xml",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".avif": "image/avif",
    ".ico": "image/x-icon",
    ".pdf": "application/pdf",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
    ".ttf": "font/ttf",
    ".otf": "font/otf",
    ".mp3": "audio/mpeg",
    ".m4a": "audio/mp4",
    ".ogg": "audio/ogg",
    ".wav": "audio/wav",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".vtt": "text/vtt; charset=utf-8",
}
TEXT_SUFFIXES = {
    ".html", ".htm", ".js", ".mjs", ".css", ".json", ".txt", ".md", ".csv",
    ".xml", ".svg", ".vtt", ".tsv", ".yml", ".yaml",
}


class ToolError(Exception):
    """A problem the user must fix; reported without a traceback."""


# --------------------------------------------------------------------------- helpers


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def read_password(path: Path) -> str:
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise ToolError(f"cannot read the password file: {error.strerror}") from None
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ToolError("the password file is not UTF-8 text") from None
    # The page trims and NFC-normalises what is typed in the same way.
    password = unicodedata.normalize("NFC", text.strip())
    if not password:
        raise ToolError("the password file is empty")
    if "\n" in password or "\r" in password:
        raise ToolError("the password file must hold a single line")
    if len(password) < 12:
        print(
            "warning: the password is shorter than 12 characters. The ciphertext is public, "
            "so it can be guessed offline; a longer password is much safer.",
            file=sys.stderr,
        )
    return password


def derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=KEY_BYTES)


def seal(key: bytes, plaintext: bytes, aad: str) -> tuple[bytes, bytes]:
    """Encrypt with a fresh random IV; the AAD is the ciphertext's path in the output."""
    iv = secrets.token_bytes(IV_BYTES)
    return iv, AESGCM(key).encrypt(iv, plaintext, aad.encode("ascii"))


def unseal(key: bytes, iv: bytes, ciphertext: bytes, aad: str) -> bytes:
    return AESGCM(key).decrypt(iv, ciphertext, aad.encode("ascii"))


def blob_path(name: str) -> str:
    return f"{BLOB_DIR}/{name}.bin"


def mime_type(path: str) -> str:
    suffix = PurePosixPath(path).suffix.lower()
    if suffix in MIME_TYPES:
        return MIME_TYPES[suffix]
    guessed, _ = mimetypes.guess_type(path)
    return guessed or "application/octet-stream"


def write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".tmp-{secrets.token_hex(6)}-{path.name}")
    temporary.write_bytes(data)
    os.replace(temporary, path)


def write_if_changed(path: Path, data: bytes) -> bool:
    if path.is_file() and path.read_bytes() == data:
        return False
    write_atomic(path, data)
    return True


def is_excluded(relative: str, patterns: list[str]) -> bool:
    parts = PurePosixPath(relative).parts
    if any(part.startswith(".") or part in SKIP_NAMES for part in parts):
        return True
    name = parts[-1] if parts else relative
    return any(fnmatch.fnmatch(relative, p) or fnmatch.fnmatch(name, p) for p in patterns)


def collect_sources(src: Path, excludes: list[str]) -> dict[str, Path]:
    """Every publishable file under src, keyed by its NFC POSIX path relative to src."""
    found: dict[str, Path] = {}
    for directory, dirnames, filenames in os.walk(src):
        base = Path(directory)
        keep = []
        for name in sorted(dirnames):
            relative = (base / name).relative_to(src).as_posix()
            if not is_excluded(relative, excludes):
                keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            path = base / name
            relative = unicodedata.normalize("NFC", path.relative_to(src).as_posix())
            if is_excluded(relative, excludes) or not path.is_file():
                continue
            found[relative] = path
    return dict(sorted(found.items()))


def gate_templates() -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for path in sorted(GATE_DIR.rglob("*")):
        if path.is_file() and not path.name.startswith("."):
            files[path.relative_to(GATE_DIR).as_posix()] = path.read_bytes()
    if "index.html" not in files or "gate.js" not in files:
        raise ToolError(f"the gate templates are missing from {GATE_DIR}")
    return files


def repository_root(start: Path) -> Path | None:
    for candidate in [start, *start.parents]:
        if (candidate / ".git").exists():
            return candidate
    return None


def check_locations(src: Path, out: Path, password_file: Path, force: bool) -> None:
    if not src.is_dir():
        raise ToolError(f"--src is not a folder: {src}")
    if out == src or src in out.parents or out in src.parents:
        raise ToolError("--src and --out must be separate folders, neither inside the other")
    if not out.parent.is_dir():
        raise ToolError(f"the parent of --out does not exist: {out.parent}")
    if out.exists():
        if not out.is_dir():
            raise ToolError(f"--out is not a folder: {out}")
        if (out / "CNAME").exists() or (out / ".git").exists():
            raise ToolError("--out looks like the root of a site or repository; give a sub-folder")
        if any(out.iterdir()) and not (out / PARAMS_FILE).exists() and not force:
            raise ToolError(
                f"{out} is not empty and was not made by this tool; "
                "pass --force to write into it anyway"
            )
    root = repository_root(out.parent)
    if root is not None:
        if root == src or root in src.parents:
            raise ToolError("--src is inside the repository; keep the plaintext app outside it")
        if root in password_file.parents:
            raise ToolError("the password file is inside the repository; keep it outside")


# --------------------------------------------------------------------------- encrypt


@dataclass
class Existing:
    salt: bytes
    key: bytes
    manifest: dict


@dataclass
class Summary:
    files: int = 0
    new: int = 0
    reused: int = 0
    removed: int = 0
    salt_note: str = ""
    manifest_written: bool = False
    bytes_out: int = 0
    warnings: list[str] = field(default_factory=list)


def load_existing(out: Path, password: str) -> tuple[Existing | None, str]:
    params_path, manifest_path = out / PARAMS_FILE, out / MANIFEST_FILE
    if not params_path.is_file() or not manifest_path.is_file():
        return None, "new output: generated a new salt"
    try:
        params = json.loads(params_path.read_text("utf-8"))
        salt = base64.b64decode(params["salt"], validate=True)
        iterations = int(params["iter"])
        version = params["v"]
    except (ValueError, KeyError, TypeError):
        return None, f"existing {PARAMS_FILE} unreadable: re-keyed every file under a new salt"
    if version != FORMAT:
        return None, "existing output uses another format: re-keyed every file under a new salt"
    if iterations != ITERATIONS:
        return None, f"iteration count changed to {ITERATIONS}: re-keyed every file under a new salt"
    key = derive_key(password, salt, iterations)
    sealed = manifest_path.read_bytes()
    try:
        plain = unseal(key, sealed[:IV_BYTES], sealed[IV_BYTES:], MANIFEST_FILE)
        manifest = json.loads(plain)
    except (InvalidTag, ValueError):
        return None, (
            "the password differs from the existing output's: re-keyed every file under a new salt "
            "(remembered devices will ask for the new password)"
        )
    if not isinstance(manifest, dict) or manifest.get("v") != FORMAT:
        return None, "existing manifest uses another format: re-keyed every file under a new salt"
    return Existing(salt=salt, key=key, manifest=manifest), "password unchanged: kept the salt"


def encrypt(src: Path, out: Path, password: str, excludes: list[str], entry: str) -> Summary:
    summary = Summary()
    sources = collect_sources(src, excludes)
    if entry not in sources:
        raise ToolError(f"--src has no {entry}")
    gate = gate_templates()
    clash = [p for p in gate if p in (PARAMS_FILE, MANIFEST_FILE) or p.split("/")[0] == BLOB_DIR]
    if clash:
        raise ToolError(f"gate templates clash with output names: {clash}")

    existing, summary.salt_note = load_existing(out, password)
    if existing:
        salt, key = existing.salt, existing.key
    else:
        salt = secrets.token_bytes(SALT_BYTES)
        key = derive_key(password, salt, ITERATIONS)

    blob_dir = out / BLOB_DIR
    blob_dir.mkdir(parents=True, exist_ok=True)

    # Blobs from the previous run, by plaintext digest, that can be kept as they are.
    reusable: dict[str, dict] = {}
    if existing:
        for info in existing.manifest.get("files", {}).values():
            if isinstance(info, dict) and isinstance(info.get("h"), str):
                reusable.setdefault(info["h"], info)

    def still_valid(info: dict, digest: str) -> bool:
        name = str(info.get("b", ""))
        path = blob_dir / f"{name}.bin"
        if not BLOB_NAME.match(path.name) or not path.is_file():
            return False
        try:
            plain = unseal(key, base64.b64decode(info["iv"]), path.read_bytes(), blob_path(name))
        except (InvalidTag, KeyError, ValueError):
            return False
        return hashlib.sha256(plain).hexdigest() == digest

    files: dict[str, dict] = {}
    by_digest: dict[str, dict] = {}
    for relative, path in sources.items():
        data = path.read_bytes()
        if len(data) + TAG_BYTES > GITHUB_LIMIT_BYTES:
            raise ToolError(f"{relative} is over GitHub's 100 MB file limit")
        if len(data) + TAG_BYTES > GITHUB_WARN_BYTES:
            summary.warnings.append(f"{relative} is over 50 MB; GitHub warns about files that large")
        digest = hashlib.sha256(data).hexdigest()
        blob = by_digest.get(digest)
        if blob is None:
            previous = reusable.get(digest)
            if previous is not None and still_valid(previous, digest):
                blob = {"b": previous["b"], "iv": previous["iv"]}
                summary.reused += 1
            else:
                name = secrets.token_hex(16)
                iv, ciphertext = seal(key, data, blob_path(name))
                write_atomic(blob_dir / f"{name}.bin", ciphertext)
                blob = {"b": name, "iv": b64encode(iv)}
                summary.new += 1
            by_digest[digest] = blob
        files[relative] = {"b": blob["b"], "iv": blob["iv"], "t": mime_type(relative), "s": len(data), "h": digest}
    summary.files = len(files)

    manifest = {"v": FORMAT, "entry": entry, "files": files}
    if existing is None or existing.manifest != manifest:
        plain = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        iv, ciphertext = seal(key, plain, MANIFEST_FILE)
        write_atomic(out / MANIFEST_FILE, iv + ciphertext)
        summary.manifest_written = True

    params = {"v": FORMAT, "kdf": "PBKDF2-HMAC-SHA256", "iter": ITERATIONS, "salt": b64encode(salt), "cipher": "AES-256-GCM"}
    write_if_changed(out / PARAMS_FILE, (json.dumps(params, indent=2) + "\n").encode("ascii"))

    for relative, data in gate.items():
        write_if_changed(out / relative, data)

    referenced = {f"{blob['b']}.bin" for blob in by_digest.values()}
    for path in sorted(blob_dir.iterdir()):
        if path.name not in referenced:
            if path.is_dir():
                raise ToolError(f"unexpected folder inside {blob_dir}: {path.name}")
            path.unlink()
            summary.removed += 1

    summary.bytes_out = sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
    return summary


# --------------------------------------------------------------------------- leak check

WORD = re.compile(r"[^\W\d_]{6,}")
DIGIT_RUN = re.compile(r"\d{7,}")


@dataclass
class CheckResult:
    problems: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    output_files: int = 0
    text_needles: int = 0
    name_needles: int = 0
    binary_needles: int = 0
    extra_needles: int = 0

    @property
    def ok(self) -> bool:
        return not self.problems


def tokens(text: str) -> set[str]:
    return set(WORD.findall(text)) | set(DIGIT_RUN.findall(text))


def looks_like_text(relative: str, data: bytes) -> bool:
    if PurePosixPath(relative).suffix.lower() in TEXT_SUFFIXES:
        return True
    if b"\x00" in data[:4096]:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def leak_check(
    src: Path, out: Path, password: str, excludes: list[str], extra_needles: list[str]
) -> CheckResult:
    """Fail if the output holds anything readable from src, or anything unaccounted for.

    1. Structure: the output may hold only the gate files (byte-identical to the
       templates), p.json, m.bin and b/<32 hex>.bin.
    2. Proof of encryption: m.bin and every blob must decrypt and authenticate
       with the password, and every blob must be referenced.
    3. Content: no output file may contain any word of six or more letters, or
       run of seven or more digits, from the app's text files (other than words
       the public gate itself uses), any source file name or path, samples of
       the binary files' bytes, the password, or any --needle string.
    """
    result = CheckResult()
    sources = collect_sources(src, excludes)
    gate = gate_templates()
    gate_blob = b"\n".join(gate.values())
    gate_words = tokens(gate_blob.decode("utf-8", "ignore"))

    outputs: dict[str, Path] = {}
    for path in sorted(out.rglob("*")):
        if path.is_file() or path.is_symlink():
            outputs[path.relative_to(out).as_posix()] = path
    result.output_files = len(outputs)

    # 1. Structure.
    blob_files: dict[str, Path] = {}
    for relative, path in outputs.items():
        if relative in gate:
            if path.read_bytes() != gate[relative]:
                result.problems.append(f"{relative} differs from the gate template")
        elif relative in (PARAMS_FILE, MANIFEST_FILE):
            pass
        elif relative.startswith(BLOB_DIR + "/") and BLOB_NAME.match(relative[len(BLOB_DIR) + 1 :]):
            blob_files[relative[len(BLOB_DIR) + 1 : -len(".bin")]] = path
        else:
            result.problems.append(f"unexpected file in the output: {relative}")
    for relative in gate:
        if relative not in outputs:
            result.problems.append(f"gate file missing from the output: {relative}")

    # 2. Parameters, and proof that m.bin and every blob are genuine ciphertext.
    manifest: dict | None = None
    try:
        params = json.loads((out / PARAMS_FILE).read_text("utf-8"))
        if set(params) - PARAMS_KEYS:
            result.problems.append(f"{PARAMS_FILE} has unexpected keys: {sorted(set(params) - PARAMS_KEYS)}")
        key = derive_key(password, base64.b64decode(params["salt"], validate=True), int(params["iter"]))
        sealed = (out / MANIFEST_FILE).read_bytes()
        manifest = json.loads(unseal(key, sealed[:IV_BYTES], sealed[IV_BYTES:], MANIFEST_FILE))
    except FileNotFoundError as error:
        result.problems.append(f"missing {Path(error.filename).name}")
    except InvalidTag:
        result.problems.append(f"{MANIFEST_FILE} does not decrypt with this password")
    except (ValueError, KeyError, TypeError) as error:
        result.problems.append(f"{PARAMS_FILE} or {MANIFEST_FILE} unreadable: {error}")
    if manifest is not None:
        entries = manifest.get("files", {})
        by_blob = {info["b"]: info for info in entries.values()}
        for name, path in blob_files.items():
            info = by_blob.get(name)
            if info is None:
                result.problems.append(f"{BLOB_DIR}/{name}.bin is not referenced by the manifest")
                continue
            try:
                plain = unseal(key, base64.b64decode(info["iv"]), path.read_bytes(), blob_path(name))
            except InvalidTag:
                result.problems.append(f"{BLOB_DIR}/{name}.bin does not decrypt")
                continue
            if hashlib.sha256(plain).hexdigest() != info["h"]:
                result.problems.append(f"{BLOB_DIR}/{name}.bin does not match its checksum")
        for name in by_blob:
            if name not in blob_files:
                result.problems.append(f"the manifest names a missing blob: {BLOB_DIR}/{name}.bin")
        for relative, path in sources.items():
            info = entries.get(relative)
            if info is None or info.get("h") != hashlib.sha256(path.read_bytes()).hexdigest():
                result.warnings.append(f"the output is older than the source: {relative}")

    # 3. Content.
    text_needles: set[str] = set()
    name_needles: set[str] = set()
    byte_needles: list[tuple[str, bytes]] = []
    for relative, path in sources.items():
        pure = PurePosixPath(relative)
        for candidate in (relative, pure.name, pure.stem):
            if len(candidate) >= 5 and candidate.encode("utf-8") not in gate_blob:
                name_needles.add(candidate)
        data = path.read_bytes()
        if looks_like_text(relative, data):
            text_needles |= tokens(data.decode("utf-8", "ignore")) - gate_words
        elif len(data) >= 1024:
            for fraction in (0.3, 0.5, 0.7):
                offset = int(len(data) * fraction)
                byte_needles.append((f"bytes of {relative}", data[offset : offset + 32]))
    for candidate in name_needles:
        byte_needles.append((f"the name {candidate!r}", candidate.encode("utf-8")))
    for needle in extra_needles:
        byte_needles.append((f"the string {needle!r}", needle.encode("utf-8")))
    secret = password.encode("utf-8")
    result.text_needles = len(text_needles)
    result.name_needles = len(name_needles)
    result.binary_needles = len(byte_needles) - len(name_needles) - len(extra_needles)
    result.extra_needles = len(extra_needles)

    lowered_names = [n.lower() for n in name_needles]
    for relative, path in outputs.items():
        lowered = relative.lower()
        for name in lowered_names:
            if name in lowered and relative not in gate:
                result.problems.append(f"the output path {relative} contains a source file name")
        if password in relative:
            result.problems.append("an output path contains the password")
        data = path.read_bytes()
        if secret in data:
            result.problems.append(f"{relative} contains the password")
        for label, needle in byte_needles:
            if needle in data:
                result.problems.append(f"{relative} contains {label}")
        found = text_needles & tokens(data.decode("utf-8", "ignore"))
        if found:
            sample = ", ".join(sorted(found)[:8])
            result.problems.append(f"{relative} contains {len(found)} words from the app, e.g. {sample}")
    return result


def report_check(result: CheckResult) -> None:
    for warning in result.warnings:
        print(f"warning: {warning}")
    checked = (
        f"{result.output_files} output files; {result.text_needles} words and numbers, "
        f"{result.name_needles} file names, {result.binary_needles} binary samples, "
        f"{result.extra_needles} extra strings and the password searched"
    )
    if result.ok:
        print(f"Leak check passed: {checked}.")
    else:
        print(f"LEAK CHECK FAILED ({checked}):")
        for problem in result.problems:
            print(f"  - {problem}")
        print("Do not commit this output until the check passes.")


# --------------------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Encrypt a static app for password-protected hosting, then check the output for leaks."
    )
    parser.add_argument("--src", required=True, type=Path, help="folder holding the plaintext app (index.html + files)")
    parser.add_argument("--out", required=True, type=Path, help="folder to write; it is served as the password page")
    parser.add_argument("--password-file", required=True, type=Path, help="file whose single line is the password")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="leave out matching files (repeatable)")
    parser.add_argument("--entry", default="index.html", help="the app's HTML file (default: index.html)")
    parser.add_argument("--force", action="store_true", help="allow writing into a non-empty folder this tool did not make")
    parser.add_argument("--check-only", action="store_true", help="only run the leak check on an existing output")
    parser.add_argument("--needle", action="append", default=[], metavar="TEXT", help="extra text the leak check must not find (repeatable)")
    args = parser.parse_args(argv)

    src = args.src.expanduser().resolve()
    out = args.out.expanduser().absolute()
    out = out.parent.resolve() / out.name
    password_file = args.password_file.expanduser().resolve()
    try:
        check_locations(src, out, password_file, args.force)
        password = read_password(password_file)
        if not args.check_only:
            summary = encrypt(src, out, password, args.exclude, args.entry)
            for warning in summary.warnings:
                print(f"warning: {warning}")
            print(
                f"Encrypted {summary.files} files into {out}: {summary.new} blobs written, "
                f"{summary.reused} kept unchanged, {summary.removed} removed; "
                f"manifest {'rewritten' if summary.manifest_written else 'unchanged'}; "
                f"{summary.bytes_out / 1_048_576:.1f} MB in total."
            )
            print(f"Salt: {summary.salt_note}.")
        elif not out.is_dir():
            raise ToolError(f"--out does not exist: {out}")
        result = leak_check(src, out, password, args.exclude, args.needle)
    except ToolError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    report_check(result)
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(main())
