"""Isolated runtime sandbox harness for Tier 1 `verify.py` execution.

Launched by `pack_checker.run_verifier_self_test()` ONLY AFTER Tier 0 Safety Gate
and VerifiedItem v1 schema validation have passed. Never called on Tier 0 failure.

Defense-in-depth layers (zero external dependencies, Python 3.11+ stdlib only):
  1. Process isolation (`python -I -B -X utf8`, scrubbed environment, ephemeral temp dir, timeout, POSIX rlimits)
  2. Restricted, read-only `__builtins__` (`_ImmutableBuiltins` backed by `types.MappingProxyType`)
     stripping `eval`, `exec`, `compile`, `breakpoint`, `globals`, `locals`, `vars`,
     `setattr`, `delattr`, `input`, and guarding `__import__`, `open`, `getattr`, `hasattr`, `type`, `super`
  3. Explicit module import allowlist + restricted `sys`, `os`, `os.path`, `operator`,
     `dataclasses`, `shutil`, `urllib.request` facades
  4. Non-disarmable PEP 578 `sys.addaudithook` (immutable closure state, zero disarm flag)
     enforcing process, dynamic-exec, post-arm importlib lock-down, import allowlist,
     confined filesystem (read-only, workspace/temp confinement, no raw fd/dir_fd bypass,
     POSIX left-to-right symlink resolution, & normalized secret-path blocking),
     and network host / HTTP-method / urllib-stack / SSRF policies at the C boundary
"""

from __future__ import annotations

import argparse
import builtins as _real_builtins
import json
import os as _real_os
import re
import socket as _real_socket
import stat as _real_stat
import sys as _real_sys
import sysconfig as _real_sysconfig
import types
from pathlib import Path
from typing import Any

try:
    import resource as _resource
except ImportError:  # Windows
    _resource = None  # type: ignore[assignment]

SECRET_PATH_SEGMENTS: frozenset[str] = frozenset(
    {
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".git-credentials",
    }
)

SECRET_PATH_SUBSTRINGS: tuple[str, ...] = (
    "/etc/passwd",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/.docker/config.json",
    "/.config/gh/hosts.yml",
)

BANNED_DUNDER_ATTRS: frozenset[str] = frozenset(
    {
        "__subclasses__",
        "__builtins__",
        "__globals__",
        "__code__",
        "__closure__",
        "__import__",
        "__bases__",
        "__mro__",
        "__getattribute__",
        "__loader__",
        "__spec__",
        "__dict__",
        "__traceback__",
        "tb_frame",
        "tb_next",
        "f_back",
        "f_locals",
        "f_globals",
        "f_builtins",
        "f_code",
        "gi_frame",
        "gi_code",
        "cr_frame",
        "cr_code",
        "ag_frame",
        "ag_code",
    }
)

DANGEROUS_MODULE_ATTRS: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "chdir",
        "utime",
        "environ",
        "environb",
        "getenv",
        "putenv",
        "unsetenv",
        "__import__",
        "eval",
        "exec",
        "compile",
        "breakpoint",
        "rmtree",
        "remove",
        "unlink",
        "rmdir",
        "removedirs",
        "rename",
        "replace",
        "chmod",
        "chown",
        "startfile",
        "fork",
        "kill",
        "killpg",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "posix_spawn",
        "posix_spawnp",
        "import_module",
        "expanduser",
        "home",
        "modules",
        "attrgetter",
        "methodcaller",
        "_getframe",
        "addaudithook",
        "settrace",
        "setprofile",
        "meta_path",
        "path_hooks",
    }
)

ALWAYS_ALLOWED_MODULES: frozenset[str] = frozenset(
    {
        "__future__",
        "_strptime",
        "abc",
        "argparse",
        "array",
        "base64",
        "binascii",
        "bisect",
        "calendar",
        "cmath",
        "codecs",
        "collections",
        "collections.abc",
        "contextlib",
        "copy",
        "csv",
        "dataclasses",
        "datetime",
        "decimal",
        "difflib",
        "encodings",
        "enum",
        "fnmatch",
        "fractions",
        "functools",
        "hashlib",
        "heapq",
        "hmac",
        "html",
        "html.parser",
        "io",
        "ipaddress",
        "itertools",
        "json",
        "keyword",
        "math",
        "numbers",
        "operator",
        "os",
        "os.path",
        "pathlib",
        "pprint",
        "re",
        "statistics",
        "string",
        "struct",
        "sys",
        "textwrap",
        "time",
        "tomllib",
        "typing",
        "unicodedata",
        "urllib",
        "urllib.parse",
        "uuid",
        "xml",
        "xml.etree",
        "xml.etree.ElementTree",
        "zlib",
    }
)

NETWORK_ALLOWED_MODULES: frozenset[str] = frozenset(
    {"urllib.request", "urllib.error"}
)

WRITABLE_FS_EXTRA_MODULES: frozenset[str] = frozenset({"shutil", "tempfile"})

_PREIMPORT_EXTRA_STDLIB_SUBMODULES: tuple[str, ...] = (
    "_blake2",
    "_colorize",
    "_md5",
    "_sha1",
    "_sha2",
    "_sha3",
    "_sha256",
    "_sha512",
    "annotationlib",
    "atexit",
    "copyreg",
    "errno",
    "genericpath",
    "gettext",
    "glob",
    "html.entities",
    "locale",
    "ntpath",
    "pathlib.types",
    "posixpath",
    "pyexpat",
    "random",
    "reprlib",
    "stat",
    "stringprep",
    "tomllib._parser",
    "tomllib._re",
    "tomllib._types",
    "warnings",
    "weakref",
    "xml.etree.ElementPath",
    "xml.parsers",
    "xml.parsers.expat",
)

_PREIMPORT_COMMON_ENCODINGS: tuple[str, ...] = (
    "ascii",
    "base64_codec",
    "big5",
    "charmap",
    "cp037",
    "cp437",
    "cp850",
    "cp932",
    "cp949",
    "cp1250",
    "cp1251",
    "cp1252",
    "cp1253",
    "cp1254",
    "cp1255",
    "cp1256",
    "cp1257",
    "cp1258",
    "euc_jp",
    "euc_kr",
    "gb2312",
    "gbk",
    "gb18030",
    "hex_codec",
    "idna",
    "iso8859_1",
    "iso8859_2",
    "iso8859_15",
    "latin_1",
    "mac_roman",
    "mbcs",
    "oem",
    "punycode",
    "raw_unicode_escape",
    "shift_jis",
    "unicode_escape",
    "utf_7",
    "utf_8",
    "utf_8_sig",
    "utf_16",
    "utf_16_be",
    "utf_16_le",
    "utf_32",
    "utf_32_be",
    "utf_32_le",
    "zlib_codec",
)

_PREIMPORT_NETWORK_RUNTIME_SUBMODULES: tuple[str, ...] = (
    "urllib.response",
    "http",
    "http.client",
    "http.cookiejar",
    "selectors",
    "ssl",
    "socket",
    "email",
    "email.parser",
    "email.message",
    "email.feedparser",
    "email.generator",
    "email.header",
    "email.policy",
    "email.utils",
    "email.errors",
    "email.charset",
    "email.encoders",
    "email.quoprimime",
    "email.base64mime",
    "email._policybase",
    "email._parseaddr",
    "email._encoded_words",
    "email.iterators",
)

AUDIT_ALWAYS_BLOCKED_IMPORTS: frozenset[str] = frozenset(
    {
        "subprocess",
        "ctypes",
        "_ctypes",
        "cffi",
        "pty",
        "fcntl",
        "sqlite3",
        "_sqlite3",
        "dbm",
        "_dbm",
        "_gdbm",
        "mmap",
        "marshal",
        "pickle",
        "_pickle",
        "shelve",
        "multiprocessing",
        "webbrowser",
        "ftplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
        "paramiko",
        "pexpect",
        "runpy",
        "code",
        "codeop",
        "pdb",
        "bdb",
        "venv",
        "ensurepip",
        "signal",
        "_signal",
        "msvcrt",
        "gc",
        "tkinter",
        "_tkinter",
        "zipimport",
        "pkgutil",
        "_imp",
        "_frozen_importlib",
        "_frozen_importlib_external",
        "_posixsubprocess",
        "_winapi",
        "winreg",
        "requests",
        "httpx",
        "aiohttp",
        "websockets",
        "builtins",
        "importlib",
        "inspect",
        "posix",
        "nt",
        "_io",
        "pwd",
        "grp",
        "resource",
        "threading",
        "_thread",
    }
)

AUDIT_NO_NETWORK_BLOCKED_IMPORTS: frozenset[str] = frozenset(
    {
        "socket",
        "_socket",
        "http",
        "http.client",
        "ssl",
        "_ssl",
        "urllib.request",
        "asyncio",
        "selectors",
    }
)

AUDIT_UNCONDITIONALLY_BLOCKED_EVENTS: frozenset[str] = frozenset(
    {
        "subprocess.Popen",
        "os.system",
        "os.popen",
        "os.chdir",
        "os.spawn",
        "os.exec",
        "os.fork",
        "os.forkpty",
        "os.posix_spawn",
        "os.kill",
        "os.killpg",
        "os.startfile",
        "os.add_dll_directory",
        "os.putenv",
        "os.unsetenv",
        "os.chmod",
        "os.chown",
        "os.symlink",
        "os.link",
        "shutil.chown",
        "socket.sethostname",
        "webbrowser.open",
        "sys._current_frames",
        "sys._current_exceptions",
        "sys.breakpointhook",
        "sys.settrace",
        "sys.setprofile",
        "sys.set_asyncgen_hooks",
        "sys.addaudithook",
        "sqlite3.connect",
        "sqlite3.enable_load_extension",
        "mmap.__new__",
        "pickle.find_class",
        "gc.get_objects",
        "gc.get_referrers",
        "gc.get_referents",
    }
)

AUDIT_UNCONDITIONALLY_BLOCKED_PREFIXES: tuple[str, ...] = (
    "ctypes.",
    "cffi.",
    "winreg.",
    "_winapi.",
    "_posixsubprocess.",
    "msvcrt.",
    "pty.",
    "fcntl.",
    "signal.",
    "_signal.",
    "faulthandler.",
    "syslog.",
    "resource.",
    "spwd.",
    "termios.",
    "sqlite3.",
    "mmap.",
    "ftplib.",
    "smtplib.",
    "poplib.",
    "imaplib.",
    "telnetlib.",
    "nntplib.",
    "webbrowser.",
    "cpython.",
)

AUDIT_READONLY_BLOCKED_EVENTS: frozenset[str] = frozenset(
    {
        "os.remove",
        "os.rmdir",
        "os.rename",
        "os.mkdir",
        "os.truncate",
        "os.ftruncate",
        "os.utime",
        "os.chflags",
        "os.setxattr",
        "os.removexattr",
        "shutil.copyfile",
        "shutil.copytree",
        "shutil.move",
        "shutil.rmtree",
        "shutil.make_archive",
        "shutil.unpack_archive",
    }
)

_SLASH_COLLAPSE_RE = re.compile(r"/+")
_URL_SCHEME_AUTH_RE = re.compile(r"^\s*([a-zA-Z][a-zA-Z0-9+.-]*):(?://([^/?#\\]*))?")
_STDLIB_INTERNAL_ONLY_IMPORTS: frozenset[str] = frozenset(
    {"builtins", "importlib", "posix", "nt", "_io", "threading", "_thread"}
)

_C_INET_PTON = _real_socket.inet_pton
_AF_INET = _real_socket.AF_INET
_AF_INET6 = _real_socket.AF_INET6

# Exact IANA special-purpose IPv4 blocks (matching Python 3.12+ `not ip.is_global` + multicast/reserved)
_NON_PUBLIC_V4_NETS: tuple[tuple[int, int], ...] = (
    (0x00000000, 0xFF000000),  # 0.0.0.0/8 ("This network" / unspecified)
    (0x0A000000, 0xFF000000),  # 10.0.0.0/8 (RFC 1918 private)
    (0x64400000, 0xFFC00000),  # 100.64.0.0/10 (RFC 6598 CGNAT / Alibaba IMDS 100.100.100.200)
    (0x7F000000, 0xFF000000),  # 127.0.0.0/8 (loopback)
    (0xA9FE0000, 0xFFFF0000),  # 169.254.0.0/16 (link-local / cloud IMDS)
    (0xAC100000, 0xFFF00000),  # 172.16.0.0/12 (RFC 1918 private)
    (0xC0000000, 0xFFFFFF00),  # 192.0.0.0/24 (IETF protocol assignments)
    (0xC0000200, 0xFFFFFF00),  # 192.0.2.0/24 (TEST-NET-1)
    (0xC0A80000, 0xFFFF0000),  # 192.168.0.0/16 (RFC 1918 private)
    (0xC6120000, 0xFFFE0000),  # 198.18.0.0/15 (benchmarking)
    (0xC6336400, 0xFFFFFF00),  # 198.51.100.0/24 (TEST-NET-2)
    (0xCB007100, 0xFFFFFF00),  # 203.0.113.0/24 (TEST-NET-3)
    (0xE0000000, 0xF0000000),  # 224.0.0.0/4 (multicast)
    (0xF0000000, 0xF0000000),  # 240.0.0.0/4 (reserved + broadcast 255.255.255.255)
)

_HTTP_BODY_HEADER_RE = re.compile(
    rb"(?:\r\n|\n)[ \t]*(?:content-length|transfer-encoding)[ \t]*:",
    re.IGNORECASE,
)

_EXCLUDED_SITE_DIR_NAMES: frozenset[str] = frozenset(
    {"site-packages", "dist-packages", "vendor-packages"}
)

_ALLOWED_FROZEN_STDLIB_PREFIXES: tuple[str, ...] = (
    "<frozen importlib._bootstrap",
    "<frozen os>",
    "<frozen posixpath>",
    "<frozen ntpath>",
    "<frozen genericpath>",
    "<frozen io>",
    "<frozen codecs>",
    "<frozen abc>",
    "<frozen _collections_abc>",
    "<frozen stat>",
    "<frozen site>",
    "<frozen _sitebuiltins>",
    "<frozen getpath>",
)

SAFE_BUILTIN_NAMES: tuple[str, ...] = (
    "ArithmeticError",
    "AssertionError",
    "AttributeError",
    "BaseException",
    "BlockingIOError",
    "BrokenPipeError",
    "BufferError",
    "BytesWarning",
    "ChildProcessError",
    "ConnectionAbortedError",
    "ConnectionError",
    "ConnectionRefusedError",
    "ConnectionResetError",
    "DeprecationWarning",
    "EOFError",
    "Ellipsis",
    "Exception",
    "FileExistsError",
    "FileNotFoundError",
    "FloatingPointError",
    "FutureWarning",
    "GeneratorExit",
    "ImportError",
    "ImportWarning",
    "IndentationError",
    "IndexError",
    "InterruptedError",
    "IsADirectoryError",
    "KeyError",
    "KeyboardInterrupt",
    "LookupError",
    "MemoryError",
    "ModuleNotFoundError",
    "NameError",
    "NotADirectoryError",
    "NotImplemented",
    "NotImplementedError",
    "OSError",
    "OverflowError",
    "PendingDeprecationWarning",
    "PermissionError",
    "ProcessLookupError",
    "RecursionError",
    "ReferenceError",
    "ResourceWarning",
    "RuntimeError",
    "RuntimeWarning",
    "StopAsyncIteration",
    "StopIteration",
    "SyntaxError",
    "SyntaxWarning",
    "SystemError",
    "SystemExit",
    "TabError",
    "TimeoutError",
    "TypeError",
    "UnboundLocalError",
    "UnicodeDecodeError",
    "UnicodeEncodeError",
    "UnicodeError",
    "UnicodeTranslateError",
    "UnicodeWarning",
    "UserWarning",
    "ValueError",
    "Warning",
    "ZeroDivisionError",
    "False",
    "None",
    "True",
    "__build_class__",
    "abs",
    "aiter",
    "all",
    "anext",
    "any",
    "ascii",
    "bin",
    "bool",
    "bytearray",
    "bytes",
    "callable",
    "chr",
    "classmethod",
    "complex",
    "dict",
    "divmod",
    "enumerate",
    "filter",
    "float",
    "format",
    "frozenset",
    "hash",
    "hex",
    "id",
    "int",
    "isinstance",
    "issubclass",
    "iter",
    "len",
    "list",
    "map",
    "max",
    "min",
    "next",
    "object",
    "oct",
    "ord",
    "pow",
    "print",
    "property",
    "range",
    "repr",
    "reversed",
    "round",
    "set",
    "slice",
    "sorted",
    "staticmethod",
    "str",
    "sum",
    "super",
    "tuple",
    "type",
    "zip",
)


def _strip_ip_host(host: str) -> str:
    return (host or "").strip().strip("[]").split("%", 1)[0]


def _v4_int_is_non_public(v4: int) -> bool:
    for net, mask in _NON_PUBLIC_V4_NETS:
        if (v4 & mask) == net:
            return True
    return False


def _is_non_public_ip(host: str) -> bool:
    cleaned = _strip_ip_host(host)
    if not cleaned:
        return False
    try:
        packed4 = _C_INET_PTON(_AF_INET, cleaned)
    except OSError:
        packed4 = None
    if packed4 is not None:
        return _v4_int_is_non_public(int.from_bytes(packed4, "big"))
    try:
        packed6 = _C_INET_PTON(_AF_INET6, cleaned)
    except OSError:
        return False
    v6 = int.from_bytes(packed6, "big")
    # Unwrap IPv4-mapped ::ffff:0:0/96 consistently across Python 3.11-3.15
    if (v6 >> 32) == 0xFFFF:
        return _v4_int_is_non_public(v6 & 0xFFFFFFFF)
    # 6to4 (2002::/16): inspect embedded IPv4 address
    if (v6 >> 112) == 0x2002:
        return _v4_int_is_non_public((v6 >> 80) & 0xFFFFFFFF)
    # NAT64 well-known prefix (64:ff9b::/96): inspect embedded IPv4 address
    if (v6 >> 32) == 0x0064FF9B0000000000000000:
        return _v4_int_is_non_public(v6 & 0xFFFFFFFF)
    # Outside IANA global unicast (2000::/3) -> loopback, ULA, link-local, multicast, unspecified, discard, etc.
    if (v6 >> 125) != 0b001:
        return True
    # Special-purpose non-global sub-blocks inside 2000::/3 (Teredo 2001:0::/32, IETF 2001::/23, docs 2001:db8::/32, 3fff::/20)
    if (v6 >> 105) == (0x20010000 >> 9):  # 2001:0000::/23 (includes Teredo, benchmarking 2001:2::/48, ORCHID)
        return True
    if (v6 >> 96) == 0x20010DB8:  # 2001:db8::/32 (documentation)
        return True
    if (v6 >> 108) == 0x3FFF0:  # 3fff::/20 (RFC 9637 documentation)
        return True
    return False


def _build_safe_sys_facade(script_argv: list[str]) -> types.ModuleType:
    mod = types.ModuleType("sys")
    mod.argv = list(script_argv)
    mod.exit = _real_sys.exit
    mod.stdout = _real_sys.stdout
    mod.stderr = _real_sys.stderr
    mod.stdin = _real_sys.stdin
    mod.version = _real_sys.version
    mod.version_info = _real_sys.version_info
    mod.platform = _real_sys.platform
    mod.maxsize = _real_sys.maxsize
    mod.byteorder = _real_sys.byteorder
    mod.getdefaultencoding = _real_sys.getdefaultencoding
    return mod


def _build_safe_os_path_facade() -> types.ModuleType:
    mod = types.ModuleType("os.path")
    for attr in (
        "abspath",
        "basename",
        "commonpath",
        "commonprefix",
        "dirname",
        "exists",
        "getmtime",
        "getsize",
        "isabs",
        "isdir",
        "isfile",
        "islink",
        "join",
        "normcase",
        "normpath",
        "realpath",
        "relpath",
        "samefile",
        "sep",
        "altsep",
        "extsep",
        "pathsep",
        "split",
        "splitext",
    ):
        if hasattr(_real_os.path, attr):
            setattr(mod, attr, getattr(_real_os.path, attr))
    return mod


def _build_safe_os_facade(fs_mode: str, safe_os_path: types.ModuleType) -> types.ModuleType:
    mod = types.ModuleType("os")
    mod.path = safe_os_path
    for attr in (
        "sep",
        "altsep",
        "extsep",
        "pathsep",
        "linesep",
        "curdir",
        "pardir",
        "name",
        "fspath",
        "getcwd",
        "listdir",
        "scandir",
        "stat",
        "lstat",
        "walk",
        "PathLike",
    ):
        if hasattr(_real_os, attr):
            setattr(mod, attr, getattr(_real_os, attr))
    if fs_mode != "read-only":
        for attr in ("mkdir", "makedirs", "remove", "unlink", "rmdir", "rename", "replace"):
            if hasattr(_real_os, attr):
                setattr(mod, attr, getattr(_real_os, attr))
    return mod


def _build_safe_operator_facade() -> types.ModuleType:
    import operator as _real_operator

    mod = types.ModuleType("operator")
    for name in dir(_real_operator):
        if name.startswith("__") or name in ("attrgetter", "methodcaller"):
            continue
        setattr(mod, name, getattr(_real_operator, name))
    return mod


def _make_minimal_priv_builtins() -> Any:
    """Read-only minimal C builtins mapping for isolated sandbox wrappers and PEP 578 hook."""
    names = (
        "isinstance",
        "issubclass",
        "str",
        "int",
        "bool",
        "bytes",
        "bytearray",
        "memoryview",
        "tuple",
        "list",
        "set",
        "frozenset",
        "dict",
        "len",
        "any",
        "all",
        "range",
        "min",
        "max",
        "enumerate",
        "sorted",
        "reversed",
        "iter",
        "object",
        "type",
        "classmethod",
        "__build_class__",
        "PermissionError",
        "ImportError",
        "KeyError",
        "AttributeError",
        "ValueError",
        "OSError",
        "TypeError",
        "LookupError",
        "UnicodeDecodeError",
        "True",
        "False",
        "None",
    )
    return types.MappingProxyType(
        {k: getattr(_real_builtins, k) for k in names if hasattr(_real_builtins, k)}
    )


def _build_safe_shutil_facade() -> types.ModuleType:
    import shutil as _real_shutil

    real_copyfile = _real_shutil.copyfile
    real_move = _real_shutil.move
    real_isdir = _real_os.path.isdir
    real_join = _real_os.path.join
    real_basename = _real_os.path.basename
    real_fspath = _real_os.fspath
    real_makedirs = _real_os.makedirs
    real_scandir = _real_os.scandir
    real_symlink = _real_os.symlink
    real_readlink = getattr(_real_os, "readlink", None)

    def _safe_copy(src: Any, dst: Any, *, follow_symlinks: bool = True) -> Any:
        dst_s = real_fspath(dst)
        src_s = real_fspath(src)
        if real_isdir(dst_s):
            dst_s = real_join(dst_s, real_basename(src_s))
        real_copyfile(src_s, dst_s, follow_symlinks=follow_symlinks)
        return dst_s

    def _safe_copytree(
        src: Any,
        dst: Any,
        symlinks: bool = False,
        ignore: Any = None,
        copy_function: Any = _safe_copy,
        ignore_dangling_symlinks: bool = False,
        dirs_exist_ok: bool = False,
    ) -> Any:
        src_s = real_fspath(src)
        dst_s = real_fspath(dst)
        with real_scandir(src_s) as itr:
            entries = list(itr)
        ignored_names = set(ignore(src_s, [e.name for e in entries])) if ignore is not None else set()
        real_makedirs(dst_s, exist_ok=dirs_exist_ok)
        for entry in entries:
            if entry.name in ignored_names:
                continue
            src_name = real_join(src_s, entry.name)
            dst_name = real_join(dst_s, entry.name)
            if entry.is_symlink():
                if symlinks and real_readlink is not None:
                    real_symlink(real_readlink(src_name), dst_name)
                elif entry.is_dir(follow_symlinks=True):
                    _recurse[0](
                        src_name,
                        dst_name,
                        symlinks=symlinks,
                        ignore=ignore,
                        copy_function=copy_function,
                        ignore_dangling_symlinks=ignore_dangling_symlinks,
                        dirs_exist_ok=dirs_exist_ok,
                    )
                else:
                    copy_function(src_name, dst_name)
            elif entry.is_dir(follow_symlinks=False):
                _recurse[0](
                    src_name,
                    dst_name,
                    symlinks=symlinks,
                    ignore=ignore,
                    copy_function=copy_function,
                    ignore_dangling_symlinks=ignore_dangling_symlinks,
                    dirs_exist_ok=dirs_exist_ok,
                )
            else:
                copy_function(src_name, dst_name)
        return dst_s

    _recurse: list[Any] = [None]
    private_ns: dict[str, Any] = {"__builtins__": _make_minimal_priv_builtins()}
    safe_copy_iso = types.FunctionType(
        _safe_copy.__code__, private_ns, "copy", _safe_copy.__defaults__, _safe_copy.__closure__
    )
    safe_copy_iso.__kwdefaults__ = {"follow_symlinks": True}
    safe_copytree_iso = types.FunctionType(
        _safe_copytree.__code__,
        private_ns,
        "copytree",
        (False, None, safe_copy_iso, False, False),
        _safe_copytree.__closure__,
    )
    _recurse[0] = safe_copytree_iso

    mod = types.ModuleType("shutil")
    mod.copy = safe_copy_iso
    mod.copy2 = safe_copy_iso
    mod.copyfile = real_copyfile
    mod.copytree = safe_copytree_iso
    mod.move = real_move
    return mod


def _patch_argparse_for_readonly() -> None:
    """Bind a minimal 1-attribute shutil facade (get_terminal_size only) into stdlib argparse
    so ArgumentParser() / format_help() work in read-only mode after shutil eviction."""
    import argparse as _real_argparse

    terminal_size_cls = _real_os.terminal_size

    def _safe_get_terminal_size(fallback: tuple[int, int] = (80, 24)) -> Any:
        return terminal_size_cls(fallback)

    safe_shutil_ro = types.ModuleType("shutil")
    safe_shutil_ro.get_terminal_size = types.FunctionType(  # type: ignore[attr-defined]
        _safe_get_terminal_size.__code__,
        {"__builtins__": _make_minimal_priv_builtins()},
        "get_terminal_size",
        ((80, 24),),
        _safe_get_terminal_size.__closure__,
    )
    orig_import = _real_builtins.__import__

    def _ap_import(
        name: str,
        globals_dict: Any = None,
        locals_dict: Any = None,
        fromlist: Any = (),
        level: int = 0,
    ) -> Any:
        if name == "shutil" and level == 0:
            return safe_shutil_ro
        return orig_import(name, globals_dict, locals_dict, fromlist, level)

    ap_import_iso = types.FunctionType(
        _ap_import.__code__,
        {"__builtins__": _make_minimal_priv_builtins()},
        "_ap_import",
        _ap_import.__defaults__,
        _ap_import.__closure__,
    )
    ap_builtins = dict(vars(_real_builtins))
    ap_builtins["__import__"] = ap_import_iso
    _real_argparse.__dict__["__builtins__"] = ap_builtins
    if hasattr(_real_argparse, "_shutil"):
        _real_argparse._shutil = safe_shutil_ro  # type: ignore[attr-defined]
    if hasattr(_real_argparse, "shutil"):
        _real_argparse.shutil = safe_shutil_ro  # type: ignore[attr-defined]
    hf_cls = getattr(_real_argparse, "HelpFormatter", None)
    if hf_cls is not None:
        init_fn = getattr(hf_cls, "__init__", None)
        if isinstance(init_fn, types.FunctionType):
            rebound_init = types.FunctionType(
                init_fn.__code__,
                _real_argparse.__dict__,
                init_fn.__name__,
                init_fn.__defaults__,
                init_fn.__closure__,
            )
            rebound_init.__kwdefaults__ = init_fn.__kwdefaults__
            rebound_init.__doc__ = init_fn.__doc__
            rebound_init.__qualname__ = init_fn.__qualname__
            rebound_init.__module__ = init_fn.__module__
            rebound_init.__annotations__ = init_fn.__annotations__
            hf_cls.__init__ = rebound_init


def _build_safe_dataclasses_facade() -> types.ModuleType:
    import dataclasses as _real_dataclasses
    import inspect as _real_inspect

    # Provide a minimal 3-attribute inspect facade (signature + unwrap + eval_str=False get_annotations,
    # never currentframe/stack/eval) so @dataclass(slots=True), annotations, and __doc__ work across
    # Python 3.11-3.15 with zero post-arm importlib calls.
    safe_inspect = types.ModuleType("inspect")
    safe_inspect.signature = _real_inspect.signature  # type: ignore[attr-defined]
    safe_inspect.unwrap = _real_inspect.unwrap  # type: ignore[attr-defined]
    real_get_annotations = getattr(_real_inspect, "get_annotations", None)
    if real_get_annotations is not None:
        def _safe_get_annotations(*args: Any, **kwargs: Any) -> Any:
            if kwargs.get("eval_str"):
                raise PermissionError(
                    "[VeriCrate Sandbox] Blocked inspect.get_annotations(eval_str=True)"
                )
            safe_kw = {
                k: v for k, v in kwargs.items() if k not in ("globals", "locals", "eval_str")
            }
            safe_kw["eval_str"] = False
            return real_get_annotations(*args, **safe_kw)

        safe_get_annotations_iso = types.FunctionType(
            _safe_get_annotations.__code__,
            {"__builtins__": _make_minimal_priv_builtins()},
            "get_annotations",
            _safe_get_annotations.__defaults__,
            _safe_get_annotations.__closure__,
        )
        safe_inspect.get_annotations = safe_get_annotations_iso  # type: ignore[attr-defined]
    orig_import = _real_builtins.__import__

    def _dc_import(
        name: str,
        globals_dict: Any = None,
        locals_dict: Any = None,
        fromlist: Any = (),
        level: int = 0,
    ) -> Any:
        if name == "inspect" and level == 0:
            return safe_inspect
        return orig_import(name, globals_dict, locals_dict, fromlist, level)

    dc_priv_ns: dict[str, Any] = {"__builtins__": _make_minimal_priv_builtins()}
    dc_import_iso = types.FunctionType(
        _dc_import.__code__,
        dc_priv_ns,
        "_dc_import",
        _dc_import.__defaults__,
        _dc_import.__closure__,
    )

    dc_builtins = dict(vars(_real_builtins))
    dc_builtins["__import__"] = dc_import_iso
    _real_dataclasses.__dict__["__builtins__"] = dc_builtins
    if hasattr(_real_dataclasses, "inspect"):
        _real_dataclasses.inspect = safe_inspect  # type: ignore[attr-defined]

    def _rebind_dc_fn(fn: types.FunctionType) -> types.FunctionType:
        rebound = types.FunctionType(
            fn.__code__,
            _real_dataclasses.__dict__,
            fn.__name__,
            fn.__defaults__,
            fn.__closure__,
        )
        rebound.__kwdefaults__ = fn.__kwdefaults__
        rebound.__doc__ = fn.__doc__
        rebound.__qualname__ = fn.__qualname__
        rebound.__module__ = fn.__module__
        rebound.__annotations__ = fn.__annotations__
        if hasattr(fn, "__type_params__"):
            rebound.__type_params__ = fn.__type_params__
        return rebound

    for attr_name, attr_val in list(_real_dataclasses.__dict__.items()):
        if isinstance(attr_val, types.FunctionType) and attr_val.__globals__ is _real_dataclasses.__dict__:
            _real_dataclasses.__dict__[attr_name] = _rebind_dc_fn(attr_val)
        elif isinstance(attr_val, type) and getattr(attr_val, "__module__", None) == "dataclasses":
            for m_name, m_val in list(attr_val.__dict__.items()):
                if isinstance(m_val, types.FunctionType) and m_val.__globals__ is _real_dataclasses.__dict__:
                    setattr(attr_val, m_name, _rebind_dc_fn(m_val))
                elif (
                    isinstance(m_val, classmethod)
                    and isinstance(m_val.__func__, types.FunctionType)
                    and m_val.__func__.__globals__ is _real_dataclasses.__dict__
                ):
                    setattr(attr_val, m_name, classmethod(_rebind_dc_fn(m_val.__func__)))
                elif (
                    isinstance(m_val, staticmethod)
                    and isinstance(m_val.__func__, types.FunctionType)
                    and m_val.__func__.__globals__ is _real_dataclasses.__dict__
                ):
                    setattr(attr_val, m_name, staticmethod(_rebind_dc_fn(m_val.__func__)))

    mod = types.ModuleType("dataclasses")
    for attr in (
        "Field",
        "FrozenInstanceError",
        "InitVar",
        "KW_ONLY",
        "MISSING",
        "asdict",
        "astuple",
        "dataclass",
        "field",
        "fields",
        "is_dataclass",
        "make_dataclass",
        "replace",
    ):
        if hasattr(_real_dataclasses, attr):
            setattr(mod, attr, getattr(_real_dataclasses, attr))
    return mod


def _build_safe_urllib_facades(
    network_mode: str,
) -> tuple[
    types.ModuleType,
    types.ModuleType | None,
    tuple[type, ...],
    tuple[type, ...],
    types.CodeType | None,
    tuple[Any, ...] | None,
]:
    """Build restricted `urllib` and `urllib.request` facades omitting `.http`, `.socket`, `.os`, `.sys`."""
    import urllib.parse as _real_urllib_parse

    safe_urllib = types.ModuleType("urllib")
    safe_urllib.__path__ = []  # type: ignore[attr-defined]
    safe_urllib.parse = _real_urllib_parse  # type: ignore[attr-defined]
    if network_mode == "none":
        return safe_urllib, None, (), (), None, None

    import email.feedparser as _real_email_feedparser
    import email.message as _real_email_message
    import email.parser as _real_email_parser
    import http.client as _real_http_client
    import io as _real_io
    import socket as _real_socket_mod
    import ssl as _real_ssl
    import urllib.error as _real_urllib_error
    import urllib.request as _real_urllib_request
    import urllib.response as _real_urllib_response

    exact_http_conn_types: tuple[type, ...] = tuple(
        c
        for c in (
            getattr(_real_http_client, "HTTPConnection", None),
            getattr(_real_http_client, "HTTPSConnection", None),
        )
        if isinstance(c, type)
    )
    exact_http_handler_types: tuple[type, ...] = tuple(
        c
        for c in (
            getattr(_real_urllib_request, "HTTPHandler", None),
            getattr(_real_urllib_request, "HTTPSHandler", None),
        )
        if isinstance(c, type)
    )

    # Disable OS registry / macOS sysconf proxy discovery inside the isolated sandbox so
    # urlopen() never attempts winreg / _scproxy imports on Windows or macOS.
    def _no_proxies() -> dict[str, str]:
        return {}

    _empty_proxies = types.FunctionType(
        _no_proxies.__code__,
        {"__builtins__": _make_minimal_priv_builtins()},
        "getproxies",
    )
    _real_urllib_request.getproxies = _empty_proxies
    if hasattr(_real_urllib_request, "getproxies_registry"):
        _real_urllib_request.getproxies_registry = _empty_proxies  # type: ignore[attr-defined]
    if hasattr(_real_urllib_request, "getproxies_macosx_sysconf"):
        _real_urllib_request.getproxies_macosx_sysconf = _empty_proxies  # type: ignore[attr-defined]

    safe_do_open_code: types.CodeType | None = None
    safe_do_open_ctx: tuple[Any, ...] | None = None
    if network_mode == "read-only-public-apis":
        # Enforce exact stdlib HTTPHandler/HTTPSHandler, HTTPConnection/HTTPSConnection, Request,
        # unmodified SSLContext, & immutable stdlib HTTP/SSL/socket/email/builtins class/module
        # dicts, and buffer+close responses BEFORE returning from do_open so neither custom
        # SSLContext.wrap_socket, HTTPHandler subclassing, post-connect stdlib monkeypatching,
        # r.fp.raw._sock.sendall(), nor do_open.__closure__ / __globals__ tampering can smuggle
        # POST payloads over a live socket.
        _snap_targets: list[Any] = [
            _real_http_client.HTTPConnection,
            _real_http_client.HTTPSConnection,
            _real_http_client.HTTPResponse,
            _real_http_client.HTTPMessage,
            _real_ssl.SSLContext,
            _real_ssl.SSLSocket,
            _real_socket_mod.socket,
            _real_socket_mod.SocketIO,
            _real_urllib_request.Request,
            _real_email_parser.Parser,
            _real_email_parser.BytesParser,
            _real_email_feedparser.FeedParser,
            _real_email_feedparser.BytesFeedParser,
            _real_email_message.Message,
            _real_http_client,
            _real_ssl,
            _real_socket_mod,
            _real_email_parser,
            _real_email_feedparser,
            _real_email_message,
            _real_builtins,
        ]
        _integrity_snaps: tuple[tuple[Any, tuple[tuple[str, Any], ...]], ...] = tuple(
            (target.__dict__, tuple(target.__dict__.items()))
            for target in _snap_targets
            if target is not None
        )
        _ctx: tuple[Any, ...] = (
            exact_http_handler_types,
            exact_http_conn_types,
            _real_urllib_request.AbstractHTTPHandler.do_open,
            _real_io.BytesIO,
            _real_urllib_response.addinfourl,
            _real_builtins.type,
            _real_builtins.len,
            _real_builtins.int,
            _real_builtins.float,
            _real_builtins.bool,
            _real_builtins.str,
            _real_builtins.dict,
            _real_builtins.object.__getattribute__,
            _real_builtins.object(),
            PermissionError,
            ValueError,
            32 * 1024 * 1024,
            _real_urllib_request.Request,
            _real_ssl.SSLContext,
            _real_http_client.HTTPResponse,
            _real_http_client.HTTPResponse.read,
            _real_http_client.HTTPResponse.close,
            _real_socket_mod._GLOBAL_DEFAULT_TIMEOUT,
            frozenset({"context", "check_hostname"}),
            frozenset(
                {
                    "get_method",
                    "get_full_url",
                    "has_header",
                    "is_unredirected_header",
                    "header_items",
                    "get_header",
                    "add_header",
                    "add_unredirected_header",
                    "full_url",
                    "data",
                }
            ),
            _real_urllib_request.__dict__,
            _real_urllib_request.URLError,
            _integrity_snaps,
        )

        def _safe_do_open(self: Any, http_class: Any, req: Any, **http_conn_args: Any) -> Any:
            (
                exact_handlers,
                exact_conns,
                orig_fn,
                bio_cls,
                info_cls,
                r_type,
                r_len,
                r_int,
                r_float,
                r_bool,
                r_str,
                r_dict,
                obj_getattribute,
                sentinel,
                perm_err,
                val_err,
                max_bytes,
                req_cls,
                ssl_ctx_cls,
                http_resp_cls,
                orig_resp_read,
                orig_resp_close,
                default_timeout,
                allowed_conn_kwargs,
                forbidden_req_keys,
                urllib_req_dict,
                orig_url_error,
                integrity_snaps,
            ) = _ctx
            if r_type(self) not in exact_handlers:
                raise perm_err(
                    "[VeriCrate Sandbox] Blocked custom HTTPHandler subclass under read-only-public-apis"
                )
            handler_dict = obj_getattribute(self, "__dict__")
            dbg_val = handler_dict.get("_debuglevel", 0)
            if r_type(dbg_val) is not r_int:
                raise perm_err(
                    "[VeriCrate Sandbox] Blocked non-int HTTPHandler._debuglevel under read-only-public-apis"
                )
            if http_class not in exact_conns:
                raise perm_err(
                    "[VeriCrate Sandbox] Blocked custom HTTPConnection class under read-only-public-apis"
                )
            if r_type(req) is not req_cls:
                raise perm_err(
                    "[VeriCrate Sandbox] Blocked custom Request class under read-only-public-apis"
                )
            req_dict = obj_getattribute(req, "__dict__")
            for fk in forbidden_req_keys:
                if fk in req_dict:
                    raise perm_err(
                        "[VeriCrate Sandbox] Blocked shadowed Request method/property under read-only-public-apis"
                    )
            if req_dict.get("_data") is not None:
                raise perm_err(
                    "[VeriCrate Sandbox] Blocked request body under read-only-public-apis"
                )
            if req_dict.get("_tunnel_host"):
                raise perm_err(
                    "[VeriCrate Sandbox] Blocked HTTP CONNECT proxy tunnel under read-only-public-apis"
                )
            for str_field in ("host", "selector", "method", "_full_url", "type"):
                sv = req_dict.get(str_field)
                if sv is not None and r_type(sv) is not r_str:
                    raise perm_err(
                        "[VeriCrate Sandbox] Blocked non-str Request field under read-only-public-apis"
                    )
            to_val = req_dict.get("timeout", sentinel)
            if (
                to_val is not sentinel
                and to_val is not None
                and to_val is not default_timeout
                and r_type(to_val) is not r_int
                and r_type(to_val) is not r_float
            ):
                raise perm_err(
                    "[VeriCrate Sandbox] Blocked non-numeric Request.timeout under read-only-public-apis"
                )
            for hdr_field in ("headers", "unredirected_hdrs"):
                hdr_map = req_dict.get(hdr_field)
                if r_type(hdr_map) is not r_dict:
                    raise perm_err(
                        "[VeriCrate Sandbox] Blocked non-dict Request headers under read-only-public-apis"
                    )
                for hk, hv in hdr_map.items():
                    if r_type(hk) is not r_str or r_type(hv) is not r_str:
                        raise perm_err(
                            "[VeriCrate Sandbox] Blocked non-str Request header entry under read-only-public-apis"
                        )
            for kw_k, kw_v in http_conn_args.items():
                if kw_k not in allowed_conn_kwargs:
                    raise perm_err(
                        "[VeriCrate Sandbox] Blocked unexpected HTTPConnection argument under read-only-public-apis"
                    )
                if kw_k == "context" and kw_v is not None:
                    if (
                        r_type(kw_v) is not ssl_ctx_cls
                        or r_len(obj_getattribute(kw_v, "__dict__")) != 0
                    ):
                        raise perm_err(
                            "[VeriCrate Sandbox] Blocked custom or modified SSLContext under read-only-public-apis"
                        )
                elif kw_k == "check_hostname" and kw_v is not None:
                    if r_type(kw_v) is not r_bool:
                        raise perm_err(
                            "[VeriCrate Sandbox] Blocked non-bool check_hostname under read-only-public-apis"
                        )
            if urllib_req_dict.get("URLError", sentinel) is not orig_url_error:
                raise perm_err(
                    "[VeriCrate Sandbox] Blocked tampered urllib.request runtime under read-only-public-apis"
                )
            for cur_dict, snap_items in integrity_snaps:
                if r_len(cur_dict) != r_len(snap_items):
                    raise perm_err(
                        "[VeriCrate Sandbox] Blocked tampered stdlib HTTP/SSL/socket runtime under read-only-public-apis"
                    )
                for snap_k, snap_v in snap_items:
                    if cur_dict.get(snap_k, sentinel) is not snap_v:
                        raise perm_err(
                            "[VeriCrate Sandbox] Blocked tampered stdlib HTTP/SSL/socket runtime under read-only-public-apis"
                        )
            raw_resp = orig_fn(self, http_class, req, **http_conn_args)
            if r_type(raw_resp) is not http_resp_cls:
                raise perm_err(
                    "[VeriCrate Sandbox] Blocked custom HTTPResponse object under read-only-public-apis"
                )
            try:
                body = orig_resp_read(raw_resp, max_bytes + 1)
                if r_len(body) > max_bytes:
                    raise val_err(
                        f"[VeriCrate Sandbox] HTTP response exceeded {max_bytes} byte limit"
                    )
                resp_dict = obj_getattribute(raw_resp, "__dict__")
                headers = resp_dict.get("headers")
                url = resp_dict.get("url")
                status = resp_dict.get("status")
                reason = resp_dict.get("reason", "")
                version = resp_dict.get("version", 11)
            finally:
                orig_resp_close(raw_resp)
            buffered = info_cls(bio_cls(body), headers, url, status)
            buffered.reason = reason  # type: ignore[attr-defined]
            buffered.msg = reason  # type: ignore[attr-defined]
            buffered.version = version  # type: ignore[attr-defined]
            buffered.getheader = headers.get  # type: ignore[attr-defined]
            buffered.getheaders = headers.items  # type: ignore[attr-defined]
            return buffered

        safe_do_open_iso = types.FunctionType(
            _safe_do_open.__code__,
            {"__builtins__": _make_minimal_priv_builtins()},
            "do_open",
            _safe_do_open.__defaults__,
            _safe_do_open.__closure__,
        )
        safe_do_open_code = safe_do_open_iso.__code__
        safe_do_open_ctx = _ctx
        _real_urllib_request.AbstractHTTPHandler.do_open = safe_do_open_iso  # type: ignore[method-assign]

    safe_req = types.ModuleType("urllib.request")
    for attr in (
        "AbstractBasicAuthHandler",
        "AbstractDigestAuthHandler",
        "AbstractHTTPHandler",
        "BaseHandler",
        "HTTPBasicAuthHandler",
        "HTTPCookieProcessor",
        "HTTPDefaultErrorHandler",
        "HTTPDigestAuthHandler",
        "HTTPError",
        "HTTPErrorProcessor",
        "HTTPHandler",
        "HTTPPasswordMgr",
        "HTTPPasswordMgrWithDefaultRealm",
        "HTTPPasswordMgrWithPriorAuth",
        "HTTPRedirectHandler",
        "HTTPSHandler",
        "OpenerDirector",
        "ProxyBasicAuthHandler",
        "ProxyDigestAuthHandler",
        "ProxyHandler",
        "Request",
        "URLError",
        "UnknownHandler",
        "addclosehook",
        "addinfourl",
        "build_opener",
        "getproxies",
        "install_opener",
        "parse_http_list",
        "parse_keqv_list",
        "pathname2url",
        "quote",
        "request_host",
        "unquote",
        "unquote_to_bytes",
        "unwrap",
        "url2pathname",
        "urljoin",
        "urlopen",
        "urlparse",
        "urlsplit",
        "urlunparse",
    ):
        if hasattr(_real_urllib_request, attr):
            setattr(safe_req, attr, getattr(_real_urllib_request, attr))

    safe_urllib.error = _real_urllib_error  # type: ignore[attr-defined]
    safe_urllib.request = safe_req  # type: ignore[attr-defined]
    return (
        safe_urllib,
        safe_req,
        exact_http_conn_types,
        exact_http_handler_types,
        safe_do_open_code,
        safe_do_open_ctx,
    )


def _path_is_under(norm_path: str, prefix: str) -> bool:
    if norm_path == prefix:
        return True
    sep = _real_os.sep
    if prefix.endswith(sep):
        return norm_path.startswith(prefix)
    return norm_path.startswith(prefix + sep)


def _path_views(raw_path: Any) -> list[str]:
    if isinstance(raw_path, (bytes, bytearray)):
        text = raw_path.decode("utf-8", errors="replace")
    else:
        try:
            text = _real_os.fspath(raw_path)
            if isinstance(text, (bytes, bytearray)):
                text = text.decode("utf-8", errors="replace")
        except TypeError:
            text = str(raw_path)
    views: list[str] = []
    for resolver in (_real_os.path.abspath, _real_os.path.realpath):
        try:
            norm = _real_os.path.normcase(resolver(text))
            if norm not in views:
                views.append(norm)
        except (OSError, ValueError):
            pass
    return views


def _has_excluded_site_segment(norm_path: str, excluded_site_prefixes: tuple[str, ...]) -> bool:
    for excl in excluded_site_prefixes:
        if _path_is_under(norm_path, excl):
            return True
    parts = norm_path.replace("\\", "/").lower().split("/")
    return any(part in _EXCLUDED_SITE_DIR_NAMES for part in parts)


def _collect_stdlib_prefixes() -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Collect exact stdlib roots (never bare sys.prefix/sys.base_prefix) and excluded site dirs."""
    stdlib_roots: list[str] = []
    excluded_roots: list[str] = []

    def _add_path_variants(bucket: list[str], raw: str | None) -> None:
        if not raw:
            return
        for resolver in (_real_os.path.abspath, _real_os.path.realpath):
            try:
                norm = _real_os.path.normcase(resolver(raw))
                if norm not in bucket:
                    bucket.append(norm)
            except (OSError, ValueError):
                pass

    try:
        paths = _real_sysconfig.get_paths()
    except Exception:
        paths = {}

    for key in ("stdlib", "platstdlib"):
        _add_path_variants(stdlib_roots, paths.get(key))
    os_file = getattr(_real_os, "__file__", None)
    if os_file:
        _add_path_variants(stdlib_roots, _real_os.path.dirname(os_file))

    for key in ("stdlib", "platstdlib"):
        base = paths.get(key)
        if base:
            dyn = _real_os.path.join(base, "lib-dynload")
            if _real_os.path.isdir(dyn):
                _add_path_variants(stdlib_roots, dyn)
    for base_pref in (_real_sys.base_prefix, getattr(_real_sys, "base_exec_prefix", "")):
        if base_pref:
            dlls = _real_os.path.join(base_pref, "DLLs")
            if _real_os.path.isdir(dlls):
                _add_path_variants(stdlib_roots, dlls)
    for entry in _real_sys.path:
        if not entry:
            continue
        base_name = _real_os.path.basename(entry).lower()
        if re.fullmatch(r"python\d+\.zip", base_name):
            _add_path_variants(stdlib_roots, entry)

    for key in ("purelib", "platlib"):
        raw = paths.get(key)
        if raw:
            norm = _real_os.path.normcase(_real_os.path.abspath(raw))
            if norm not in stdlib_roots:
                _add_path_variants(excluded_roots, raw)

    return tuple(stdlib_roots), tuple(excluded_roots)


def _is_stdlib_filename(
    filename: str,
    stdlib_prefixes: tuple[str, ...],
    excluded_site_prefixes: tuple[str, ...] = (),
    pack_dir_roots: tuple[str, ...] = (),
) -> bool:
    if not filename:
        return False
    if filename.startswith("<frozen "):
        if filename.startswith(_ALLOWED_FROZEN_STDLIB_PREFIXES):
            return True
        inner = filename[len("<frozen ") :].rstrip(">").strip()
        top = inner.split(".", 1)[0]
        stdlib_mods = getattr(_real_sys, "stdlib_module_names", frozenset())
        return bool(top and top in stdlib_mods)
    if filename.startswith("<"):
        return False
    norm = _real_os.path.normcase(_real_os.path.abspath(filename))
    for p_root in pack_dir_roots:
        if _path_is_under(norm, p_root):
            return False
    if _has_excluded_site_segment(norm, excluded_site_prefixes):
        return False
    for pref in stdlib_prefixes:
        if _path_is_under(norm, pref):
            return True
    return False


def _local_pack_module_paths(pack_dir: Path) -> dict[str, Path]:
    """Map local top-level `.py` stems in `pack_dir` to non-symlink Path objects."""
    found: dict[str, Path] = {}
    try:
        for child in sorted(pack_dir.iterdir(), key=lambda p: p.name):
            if child.is_symlink():
                continue
            if child.is_file() and child.suffix == ".py" and child.stem.isidentifier():
                found[child.stem] = child.resolve()
    except OSError:
        pass
    return found


def _apply_posix_rlimits(fs_mode: str, timeout_sec: int) -> None:
    if _resource is None:
        return
    try:
        cpu_cap = max(5, int(timeout_sec) + 5)
        soft, hard = _resource.getrlimit(_resource.RLIMIT_CPU)
        new_soft = cpu_cap if soft == _resource.RLIM_INFINITY else min(soft, cpu_cap)
        new_hard = hard if hard != _resource.RLIM_INFINITY else cpu_cap + 5
        if new_soft <= new_hard:
            _resource.setrlimit(_resource.RLIMIT_CPU, (new_soft, new_hard))
    except (OSError, ValueError):
        pass
    if fs_mode == "read-only":
        try:
            _, hard = _resource.getrlimit(_resource.RLIMIT_FSIZE)
            _resource.setrlimit(_resource.RLIMIT_FSIZE, (0, hard))
        except (OSError, ValueError):
            pass


_DATACLASS_FORBIDDEN_CODEGEN_RE = re.compile(
    r"\b(?:import|eval|exec|compile|__import__|open|globals|locals|vars|__subclasses__|__globals__|__builtins__)\b"
)


def _create_isolated_audit_hook(
    *,
    fs_mode: str,
    network_mode: str,
    allowed_hosts: frozenset[str],
    allowed_modules: frozenset[str],
    stdlib_prefixes: tuple[str, ...],
    excluded_site_prefixes: tuple[str, ...],
    pack_dir_roots: tuple[str, ...],
    temp_dir_roots: tuple[str, ...],
    pack_dir_abs: str,
    runner_filename: str,
    allowed_local_codes: frozenset[Any],
    # Immutable constants & C-level primitives (zero module-global lookups at runtime)
    uncond_blocked_events: frozenset[str],
    uncond_blocked_prefixes: tuple[str, ...],
    readonly_blocked_events: frozenset[str],
    always_blocked_imports: frozenset[str],
    stdlib_internal_only_imports: frozenset[str],
    no_network_blocked_imports: frozenset[str],
    secret_path_segments: frozenset[str],
    secret_path_substrings: tuple[str, ...],
    excluded_site_dir_names: frozenset[str],
    allowed_frozen_stdlib_prefixes: tuple[str, ...],
    stdlib_module_names: frozenset[str],
    non_public_v4_nets: tuple[tuple[int, int], ...],
    write_open_mask: int,
    is_nt: bool,
    sep: str,
    http_body_header_re: Any,
    dataclass_forbidden_re: Any,
    slash_collapse_re: Any,
    url_scheme_auth_re: Any,
    code_type: type,
    c_getframe: Any,
    c_getattr: Any,
    c_fspath: Any,
    c_lstat: Any,
    c_readlink: Any,
    c_is_lnk: Any,
    c_getfullpathname: Any,
    c_getfinalpathname: Any,
    c_inet_pton: Any,
    af_inet: int,
    af_inet6: int,
    exact_http_conn_types: tuple[type, ...] = (),
    exact_http_handler_types: tuple[type, ...] = (),
    safe_do_open_code: Any = None,
    safe_do_open_ctx: Any = None,
) -> Any:
    """Build an isolated PEP 578 audit hook bound solely to private immutable closure state & C primitives."""
    workspace_roots = pack_dir_roots + temp_dir_roots

    def _normcase(p: str) -> str:
        if is_nt:
            return p.replace("/", "\\").lower()
        return p

    def _strip_win_extended_prefix(p: str) -> str:
        if p.startswith("\\\\?\\UNC\\"):
            return "\\\\" + p[8:]
        if p.startswith("\\\\?\\"):
            return p[4:]
        return p

    def _posix_normpath(raw: str) -> str:
        if not raw.startswith("/"):
            combined = pack_dir_abs.rstrip("/") + "/" + raw
        else:
            combined = raw
        out: list[str] = []
        for seg in combined.split("/"):
            if not seg or seg == ".":
                continue
            if seg == "..":
                if out:
                    out.pop()
            else:
                out.append(seg)
        return "/" + "/".join(out)

    def _safe_abspath(text: str) -> str:
        if is_nt and c_getfullpathname is not None:
            try:
                return _strip_win_extended_prefix(c_getfullpathname(text))
            except (OSError, ValueError):
                return text
        return _posix_normpath(text)

    def _safe_realpath(text: str) -> str:
        if is_nt and c_getfinalpathname is not None:
            abs_p = _safe_abspath(text)
            try:
                return _strip_win_extended_prefix(c_getfinalpathname(abs_p))
            except (OSError, ValueError):
                pass
            cur = abs_p.rstrip("\\/")
            tail: list[str] = []
            while cur:
                idx = cur.rfind("\\")
                if idx <= 0:
                    break
                parent = cur[:idx]
                leaf = cur[idx + 1 :]
                if len(parent) == 2 and parent[1] == ":":
                    parent_probe = parent + "\\"
                else:
                    parent_probe = parent
                tail.append(leaf)
                try:
                    resolved_parent = _strip_win_extended_prefix(c_getfinalpathname(parent_probe))
                    return resolved_parent.rstrip("\\") + "\\" + "\\".join(reversed(tail))
                except (OSError, ValueError):
                    if parent == cur or (len(parent) == 2 and parent[1] == ":"):
                        break
                    cur = parent
            return abs_p

        # POSIX pure-C lstat/readlink symlink resolver (immune to posixpath monkeypatching):
        # Pass uncollapsed raw_abs directly so symlinks are expanded left-to-right BEFORE popping `..`.
        raw_abs = text if text.startswith("/") else (pack_dir_abs.rstrip("/") + "/" + text)
        work = [s for s in raw_abs.split("/") if s and s != "."]
        resolved: list[str] = []
        hops = 0
        idx = 0
        while idx < len(work):
            seg = work[idx]
            idx += 1
            if not seg or seg == ".":
                continue
            if seg == "..":
                if resolved:
                    resolved.pop()
                continue
            candidate = "/" + "/".join(resolved + [seg])
            try:
                st = c_lstat(candidate)
            except OSError:
                resolved.append(seg)
                for rem in work[idx:]:
                    if not rem or rem == ".":
                        continue
                    if rem == "..":
                        if resolved:
                            resolved.pop()
                    else:
                        resolved.append(rem)
                break
            if c_is_lnk(st.st_mode) and c_readlink is not None:
                hops += 1
                if hops > 40:
                    raise PermissionError("[VeriCrate Sandbox] Symlink loop blocked")
                try:
                    target = c_readlink(candidate)
                except OSError as exc:
                    raise PermissionError(
                        f"[VeriCrate Sandbox] Unreadable symlink blocked: {candidate!r}"
                    ) from exc
                target_segs = [s for s in target.split("/") if s and s != "."]
                if target.startswith("/"):
                    resolved = []
                work = target_segs + work[idx:]
                idx = 0
            else:
                resolved.append(seg)
        return "/" + "/".join(resolved)

    def _raw_to_text(raw_path: Any) -> str:
        if isinstance(raw_path, (bytes, bytearray)):
            return raw_path.decode("utf-8", errors="replace")
        try:
            fs_val = c_fspath(raw_path)
            if isinstance(fs_val, (bytes, bytearray)):
                return fs_val.decode("utf-8", errors="replace")
            return str(fs_val)
        except TypeError:
            return str(raw_path)

    def _path_is_under_iso(norm_path: str, prefix: str) -> bool:
        if norm_path == prefix:
            return True
        if prefix.endswith(sep):
            return norm_path.startswith(prefix)
        return norm_path.startswith(prefix + sep)

    def _has_excluded_site_iso(norm_path: str) -> bool:
        for excl in excluded_site_prefixes:
            if _path_is_under_iso(norm_path, excl):
                return True
        parts = norm_path.replace("\\", "/").lower().split("/")
        return any(part in excluded_site_dir_names for part in parts)

    def _path_views_iso(raw_path: Any) -> list[str]:
        text = _raw_to_text(raw_path)
        views: list[str] = []
        for fn in (_safe_abspath, _safe_realpath):
            try:
                norm = _normcase(fn(text))
                if norm not in views:
                    views.append(norm)
            except PermissionError:
                raise
            except (OSError, ValueError):
                pass
        return views

    def _single_view_is_secret(text: str) -> bool:
        unified = slash_collapse_re.sub("/", text.replace("\\", "/")).lower()
        raw_parts = unified.split("/")
        cleaned_parts: list[str] = []
        for idx, part in enumerate(raw_parts):
            if not part:
                continue
            if idx == 0 and len(part) == 2 and part[0].isalpha() and part[1] == ":":
                cleaned_parts.append(part)
                continue
            base_seg = part.split(":", 1)[0]
            cleaned_seg = base_seg.rstrip(" .")
            if cleaned_seg:
                cleaned_parts.append(cleaned_seg)
        norm_joined = ("/" if unified.startswith("/") else "") + "/".join(cleaned_parts)
        for seg in cleaned_parts:
            if seg == ".env" or seg.startswith(".env."):
                return True
            if seg in secret_path_segments:
                return True
        for sub in secret_path_substrings:
            if sub in norm_joined:
                return True
        return False

    def _path_has_secret_iso(raw_path: Any) -> bool:
        if isinstance(raw_path, int) or raw_path is None:
            return False
        text = _raw_to_text(raw_path)
        views = [text]
        for fn in (_safe_abspath, _safe_realpath):
            try:
                resolved = fn(text)
                if resolved not in views:
                    views.append(resolved)
            except PermissionError:
                raise
            except (OSError, ValueError):
                pass
        return any(_single_view_is_secret(v) for v in views)

    def _is_write_open_iso(mode: Any, flags: Any) -> bool:
        if isinstance(mode, str) and any(ch in mode for ch in ("w", "a", "x", "+")):
            return True
        if isinstance(flags, int) and (flags & write_open_mask):
            return True
        return False

    def _is_explicit_dir_fd(val: Any) -> bool:
        # CPython PEP 578 passes DEFAULT_DIR_FD (-1 Windows, -100 Linux AT_FDCWD, -2 macOS)
        # when dir_fd is omitted; any real explicit dir_fd is a non-negative integer (>= 0).
        if val is None:
            return False
        if isinstance(val, bool):
            return True
        if isinstance(val, int):
            return val >= 0
        return True

    def _is_stdlib_file(fname: str) -> bool:
        if not fname:
            return False
        if fname.startswith("<frozen "):
            if fname.startswith(allowed_frozen_stdlib_prefixes):
                return True
            inner = fname[len("<frozen ") :].rstrip(">").strip()
            top = inner.split(".", 1)[0]
            return bool(top and top in stdlib_module_names)
        if fname.startswith("<"):
            return False
        norm = _normcase(_safe_abspath(fname))
        for p_root in pack_dir_roots:
            if _path_is_under_iso(norm, p_root):
                return False
        if _has_excluded_site_iso(norm):
            return False
        for pref in stdlib_prefixes:
            if _path_is_under_iso(norm, pref):
                return True
        return False

    def _first_external_frame(*, skip_importlib: bool = False) -> Any:
        try:
            frame = c_getframe(1)
        except ValueError:
            return None
        while frame is not None:
            fname = frame.f_code.co_filename
            norm = _normcase(_safe_abspath(fname)) if not fname.startswith("<") else fname
            if norm == runner_filename:
                frame = frame.f_back
                continue
            if skip_importlib and fname.startswith("<frozen importlib._bootstrap"):
                frame = frame.f_back
                continue
            return frame
        return None

    def _caller_is_stdlib(*, skip_importlib: bool = True) -> bool:
        frame = _first_external_frame(skip_importlib=skip_importlib)
        if frame is None:
            return False
        return _is_stdlib_file(frame.f_code.co_filename)

    def _caller_in_stdlib_suffixes(
        suffixes: tuple[str, ...],
        *,
        skip_importlib: bool = False,
        allow_importlib: bool = False,
    ) -> bool:
        frame = _first_external_frame(skip_importlib=skip_importlib)
        if frame is None:
            return False
        fname = frame.f_code.co_filename
        if not _is_stdlib_file(fname):
            return False
        if allow_importlib and fname.startswith("<frozen importlib._bootstrap"):
            return True
        norm_posix = fname.replace("\\", "/").lower()
        return any(norm_posix.endswith(s) for s in suffixes)

    def _is_direct_stdlib_http_connect() -> bool:
        """Return True iff EVERY frame from socket.connect up to stdlib http/client.py:connect
        (and under read-only-public-apis, continuing strictly through http/client.py up to
        stdlib urllib/request.py:do_open with exact stdlib HTTPConnection/HTTPHandler types) is stdlib."""
        frame = _first_external_frame(skip_importlib=False)
        saw_http_connect = False
        while frame is not None:
            fname = frame.f_code.co_filename
            if not _is_stdlib_file(fname):
                return False
            norm_posix = fname.replace("\\", "/").lower()
            if not saw_http_connect:
                if norm_posix.endswith("/http/client.py"):
                    if frame.f_code.co_name != "connect":
                        return False
                    if network_mode != "read-only-public-apis":
                        return True
                    conn_self = frame.f_locals.get("self")
                    if not exact_http_conn_types or type(conn_self) not in exact_http_conn_types:
                        return False
                    saw_http_connect = True
                    frame = frame.f_back
                    continue
                if norm_posix.endswith(("/socket.py", "/ssl.py")):
                    frame = frame.f_back
                    continue
                return False
            if norm_posix.endswith("/http/client.py"):
                frame = frame.f_back
                continue
            if norm_posix.endswith("/urllib/request.py"):
                if frame.f_code.co_name != "do_open":
                    return False
                handler_self = frame.f_locals.get("self")
                http_cls = frame.f_locals.get("http_class")
                parent = frame.f_back
                return (
                    bool(exact_http_handler_types)
                    and type(handler_self) in exact_http_handler_types
                    and http_cls in exact_http_conn_types
                    and safe_do_open_code is not None
                    and safe_do_open_ctx is not None
                    and parent is not None
                    and parent.f_code is safe_do_open_code
                    and parent.f_locals.get("_ctx") is safe_do_open_ctx
                )
            return False
        return False

    def _dataclass_source_safe_iso(source: Any) -> bool:
        if isinstance(source, (bytes, bytearray)):
            try:
                text = source.decode("utf-8")
            except UnicodeDecodeError:
                return False
        elif isinstance(source, str):
            text = source
        else:
            return False
        lines = text.splitlines()
        if not lines or not lines[0].startswith("def __create_fn__("):
            return False
        for ln in lines[1:]:
            if ln and not ln.startswith(" "):
                return False
        if dataclass_forbidden_re.search(text):
            return False
        return True

    def _allow_stdlib_compile_or_exec(event: str, args: tuple[Any, ...]) -> bool:
        frame = _first_external_frame(skip_importlib=False)
        if frame is None:
            return False
        fname = frame.f_code.co_filename
        if not _is_stdlib_file(fname) or fname.startswith("<frozen importlib._bootstrap"):
            return False
        norm_posix = fname.replace("\\", "/").lower()

        # Never permit compiling or executing code with a forged <frozen ...> or stdlib filename post-arm
        if event == "compile":
            if len(args) >= 2 and isinstance(args[1], str):
                target_fn = args[1]
                if target_fn.startswith("<frozen ") or _is_stdlib_file(target_fn):
                    return False
        elif event == "exec":
            if not args or not isinstance(args[0], code_type):
                return False
            code_fn = args[0].co_filename
            if code_fn.startswith("<frozen ") or _is_stdlib_file(code_fn):
                return False

        # 1. collections.namedtuple (validates all identifiers strictly)
        if norm_posix.endswith("/collections/__init__.py") and frame.f_code.co_name == "namedtuple":
            return True

        # 2. dataclasses: ONLY when invoked through `_process_class` (blocks direct `_create_fn` / `_FuncBuilder`)
        if norm_posix.endswith("/dataclasses.py"):
            has_process_class = False
            walk = frame
            while walk is not None:
                w_fn = walk.f_code.co_filename
                if _is_stdlib_file(w_fn) and w_fn.replace("\\", "/").lower().endswith("/dataclasses.py"):
                    if walk.f_code.co_name == "_process_class":
                        has_process_class = True
                        break
                walk = walk.f_back
            if not has_process_class:
                return False
            if event == "compile":
                return bool(args) and _dataclass_source_safe_iso(args[0])
            return True

        return False

    def _path_is_confined(raw_path: Any, *, allow_stdlib: bool) -> bool:
        views = _path_views_iso(raw_path)
        if not views:
            return False
        for view in views:
            if any(_path_is_under_iso(view, root) for root in workspace_roots):
                continue
            if allow_stdlib and not _has_excluded_site_iso(view):
                if any(_path_is_under_iso(view, pref) for pref in stdlib_prefixes):
                    continue
            return False
        return True

    def _path_is_strictly_under_temp(raw_path: Any) -> bool:
        if not temp_dir_roots:
            return False
        views = _path_views_iso(raw_path)
        if not views:
            return False
        for view in views:
            if any(
                view != troot and _path_is_under_iso(view, troot)
                for troot in temp_dir_roots
            ):
                continue
            return False
        return True

    def _check_fs_path(raw_path: Any, *, op_label: str, allow_stdlib: bool) -> None:
        if _path_has_secret_iso(raw_path):
            raise PermissionError(
                f"[VeriCrate Sandbox] Blocked secret path access in {op_label}: {raw_path!r}"
            )
        if not _path_is_confined(raw_path, allow_stdlib=allow_stdlib):
            raise PermissionError(
                f"[VeriCrate Sandbox] Blocked out-of-sandbox filesystem access in {op_label}: {raw_path!r}"
            )

    def _check_glob_pattern(base_path: Any, pattern: Any, *, op_label: str) -> None:
        pat_str = _raw_to_text(pattern)
        if _path_has_secret_iso(pat_str):
            raise PermissionError(
                f"[VeriCrate Sandbox] Blocked secret pattern in {op_label}: {pattern!r}"
            )
        norm_pat = pat_str.replace("\\", "/")
        if norm_pat.startswith("/") or (len(norm_pat) >= 2 and norm_pat[0].isalpha() and norm_pat[1] == ":"):
            raise PermissionError(
                f"[VeriCrate Sandbox] Blocked absolute pattern in {op_label}: {pattern!r}"
            )
        if any(seg == ".." for seg in norm_pat.split("/")):
            raise PermissionError(
                f"[VeriCrate Sandbox] Blocked parent-traversal pattern in {op_label}: {pattern!r}"
            )
        base_str = _raw_to_text(base_path).rstrip("\\/")
        combined = (base_str + sep + pat_str) if base_str else pat_str
        _check_fs_path(combined, op_label=op_label, allow_stdlib=False)

    def _host_allowed_iso(host: str) -> bool:
        cleaned = (host or "").strip().lower().rstrip(".")
        if not cleaned:
            return False
        return cleaned in allowed_hosts or any(cleaned.endswith("." + h) for h in allowed_hosts)

    def _strip_ip_iso(host: str) -> str:
        return (host or "").strip().strip("[]").split("%", 1)[0]

    def _v4_non_public(v4: int) -> bool:
        for net, mask in non_public_v4_nets:
            if (v4 & mask) == net:
                return True
        return False

    def _is_ip_literal_iso(host: str) -> bool:
        cleaned = _strip_ip_iso(host)
        if not cleaned:
            return False
        for fam in (af_inet, af_inet6):
            try:
                c_inet_pton(fam, cleaned)
                return True
            except OSError:
                continue
        return False

    def _is_non_public_ip_iso(host: str) -> bool:
        cleaned = _strip_ip_iso(host)
        if not cleaned:
            return False
        try:
            packed4 = c_inet_pton(af_inet, cleaned)
        except OSError:
            packed4 = None
        if packed4 is not None:
            return _v4_non_public(int.from_bytes(packed4, "big"))
        try:
            packed6 = c_inet_pton(af_inet6, cleaned)
        except OSError:
            return False
        v6 = int.from_bytes(packed6, "big")
        if (v6 >> 32) == 0xFFFF:
            return _v4_non_public(v6 & 0xFFFFFFFF)
        if (v6 >> 112) == 0x2002:
            return _v4_non_public((v6 >> 80) & 0xFFFFFFFF)
        if (v6 >> 32) == 0x0064FF9B0000000000000000:
            return _v4_non_public(v6 & 0xFFFFFFFF)
        if (v6 >> 125) != 0b001:
            return True
        if (v6 >> 105) == (0x20010000 >> 9):
            return True
        if (v6 >> 96) == 0x20010DB8:
            return True
        if (v6 >> 108) == 0x3FFF0:
            return True
        return False

    def _parse_url_scheme_host(url_str: str) -> tuple[str, str]:
        m = url_scheme_auth_re.match(url_str)
        if not m:
            return "", ""
        scheme = (m.group(1) or "").lower()
        auth = m.group(2) or ""
        if not auth or any(ch in auth for ch in (" ", "\t", "\r", "\n")):
            return scheme, ""
        hostport = auth.rsplit("@", 1)[-1]
        if hostport.startswith("["):
            end_b = hostport.find("]")
            if end_b == -1:
                return scheme, ""
            return scheme, hostport[1:end_b].lower()
        return scheme, hostport.split(":", 1)[0].lower()

    def _module_allowed_for_script(mod_name: str) -> bool:
        top = mod_name.split(".")[0]
        if mod_name == "shutil" and fs_mode == "read-only":
            return False
        if top == "urllib" and network_mode == "none" and mod_name not in ("urllib", "urllib.parse"):
            return False
        return (
            mod_name in allowed_modules
            or top in allowed_modules
            or mod_name.startswith("encodings.")
        )

    def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
        if event in uncond_blocked_events or event.startswith(uncond_blocked_prefixes):
            raise PermissionError(f"[VeriCrate Sandbox] Blocked forbidden operation: {event}")

        if fs_mode == "read-only" and event in readonly_blocked_events:
            raise PermissionError(
                f"[VeriCrate Sandbox] Blocked filesystem mutation {event!r} under read-only policy"
            )

        if event == "shutil.rmtree":
            # Strictly allowed ONLY for stdlib tempfile.TemporaryDirectory cleanup (shutil.py <- tempfile.py)
            # of a proper child directory inside the per-run ephemeral temp_dir (never with dir_fd).
            if fs_mode != "read-only" and args:
                if len(args) >= 2 and _is_explicit_dir_fd(args[1]):
                    raise PermissionError("[VeriCrate Sandbox] Blocked dir_fd in shutil.rmtree")
                f0 = _first_external_frame(skip_importlib=False)
                f1 = f0.f_back if f0 is not None else None
                from_tempfile_rmtree = (
                    f0 is not None
                    and f1 is not None
                    and _is_stdlib_file(f0.f_code.co_filename)
                    and _is_stdlib_file(f1.f_code.co_filename)
                    and f0.f_code.co_filename.replace("\\", "/").lower().endswith("/shutil.py")
                    and f1.f_code.co_filename.replace("\\", "/").lower().endswith("/tempfile.py")
                )
                if (
                    from_tempfile_rmtree
                    and not _path_has_secret_iso(args[0])
                    and _path_is_strictly_under_temp(args[0])
                ):
                    return
            raise PermissionError("[VeriCrate Sandbox] Blocked forbidden operation: shutil.rmtree")

        if event == "import" and args:
            mod_name = str(args[0])
            top = mod_name.split(".")[0]
            if mod_name in always_blocked_imports or top in always_blocked_imports:
                # Narrow stdlib-only allowlist for internal C/OS modules; user/pack code (even via
                # leaked real __import__ or _frozen_importlib._call_with_frames_removed) is ALWAYS blocked.
                if (
                    (mod_name in stdlib_internal_only_imports or top in stdlib_internal_only_imports)
                    and _caller_is_stdlib(skip_importlib=True)
                ):
                    return
                raise PermissionError(f"[VeriCrate Sandbox] Blocked forbidden module import: {mod_name!r}")
            if network_mode == "none" and (
                mod_name in no_network_blocked_imports or top in no_network_blocked_imports
            ):
                raise PermissionError(
                    f"[VeriCrate Sandbox] Blocked network module import {mod_name!r} (permissions.network='none')"
                )
            if not _caller_is_stdlib(skip_importlib=True) and not _module_allowed_for_script(mod_name):
                raise PermissionError(
                    f"[VeriCrate Sandbox] Blocked unallowlisted module import: {mod_name!r}"
                )
            return

        if event == "compile":
            if not _allow_stdlib_compile_or_exec("compile", args):
                raise PermissionError("[VeriCrate Sandbox] Blocked dynamic compile()/eval() execution")
            return

        if event == "exec":
            code_obj = args[0] if args else None
            if code_obj in allowed_local_codes:
                return
            if not _allow_stdlib_compile_or_exec("exec", args):
                raise PermissionError("[VeriCrate Sandbox] Blocked dynamic exec() execution")
            return

        if event == "code.__new__":
            raise PermissionError("[VeriCrate Sandbox] Blocked dynamic CodeType construction")

        if event == "marshal.loads":
            raise PermissionError("[VeriCrate Sandbox] Blocked dynamic marshal.loads()")

        if event == "open" and len(args) >= 3:
            path_arg, mode_arg, flags_arg = args[0], args[1], args[2]
            is_write = _is_write_open_iso(mode_arg, flags_arg)
            if fs_mode == "read-only" and is_write:
                raise PermissionError(
                    f"[VeriCrate Sandbox] Blocked write open({path_arg!r}) under read-only policy"
                )
            if isinstance(path_arg, int):
                if not _caller_in_stdlib_suffixes(("/tempfile.py", "/http/client.py", "/socket.py")):
                    raise PermissionError(
                        f"[VeriCrate Sandbox] Blocked raw file-descriptor open({path_arg!r})"
                    )
                return
            if mode_arg is None:
                # Raw os.open(path, flags) hides dir_fd; allow only stdlib tempfile
                if not _caller_in_stdlib_suffixes(("/tempfile.py",)):
                    raise PermissionError(
                        f"[VeriCrate Sandbox] Blocked raw os.open({path_arg!r})"
                    )
            _check_fs_path(path_arg, op_label="open", allow_stdlib=not is_write)
            return

        if event in ("os.listdir", "os.scandir"):
            raw_dir = args[0] if args else None
            if isinstance(raw_dir, int):
                raise PermissionError(
                    f"[VeriCrate Sandbox] Blocked file-descriptor {event}({raw_dir!r})"
                )
            target_dir = "." if raw_dir is None else raw_dir
            _check_fs_path(target_dir, op_label=event, allow_stdlib=_caller_is_stdlib())
            return

        if event == "glob.glob" and args:
            _check_fs_path(args[0], op_label=event, allow_stdlib=False)
            return

        if event in ("pathlib.Path.glob", "pathlib.Path.rglob") and args:
            _check_fs_path(args[0], op_label=event, allow_stdlib=False)
            if len(args) >= 2 and args[1] is not None:
                _check_glob_pattern(args[0], args[1], op_label=event)
            return

        if event == "os.rename" and len(args) >= 2:
            if (len(args) >= 3 and _is_explicit_dir_fd(args[2])) or (
                len(args) >= 4 and _is_explicit_dir_fd(args[3])
            ):
                raise PermissionError("[VeriCrate Sandbox] Blocked dir_fd in os.rename()")
            _check_fs_path(args[0], op_label="os.rename", allow_stdlib=False)
            _check_fs_path(args[1], op_label="os.rename", allow_stdlib=False)
            return

        if event in ("os.remove", "os.rmdir") and args:
            if len(args) >= 2 and _is_explicit_dir_fd(args[1]):
                raise PermissionError(f"[VeriCrate Sandbox] Blocked dir_fd in {event}()")
            _check_fs_path(args[0], op_label=event, allow_stdlib=False)
            return

        if event == "os.mkdir" and args:
            if len(args) >= 3 and _is_explicit_dir_fd(args[2]):
                raise PermissionError("[VeriCrate Sandbox] Blocked dir_fd in os.mkdir()")
            _check_fs_path(args[0], op_label="os.mkdir", allow_stdlib=False)
            return

        if event == "os.utime" and args:
            if len(args) >= 4 and _is_explicit_dir_fd(args[3]):
                raise PermissionError("[VeriCrate Sandbox] Blocked dir_fd in os.utime()")
            if isinstance(args[0], int):
                raise PermissionError("[VeriCrate Sandbox] Blocked fd in os.utime()")
            _check_fs_path(args[0], op_label="os.utime", allow_stdlib=False)
            return

        if event in ("os.truncate", "os.ftruncate") and args:
            if isinstance(args[0], int):
                raise PermissionError(f"[VeriCrate Sandbox] Blocked fd in {event}()")
            _check_fs_path(args[0], op_label=event, allow_stdlib=False)
            return

        if event in ("shutil.copyfile", "shutil.move", "shutil.copytree") and len(args) >= 2:
            _check_fs_path(args[0], op_label=event, allow_stdlib=False)
            _check_fs_path(args[1], op_label=event, allow_stdlib=False)
            return

        if event in ("shutil.make_archive", "shutil.unpack_archive") and args:
            _check_fs_path(args[0], op_label=event, allow_stdlib=False)
            if len(args) >= 2 and args[1] is not None:
                _check_fs_path(args[1], op_label=event, allow_stdlib=False)
            return

        if event in ("socket.bind", "socket.sendto", "socket.sendmsg"):
            raise PermissionError(f"[VeriCrate Sandbox] Blocked {event}()")

        if event == "socket.connect":
            if network_mode == "none":
                raise PermissionError(
                    "[VeriCrate Sandbox] Blocked socket.connect (permissions.network='none')"
                )
            if not _is_direct_stdlib_http_connect():
                raise PermissionError(
                    "[VeriCrate Sandbox] Blocked direct non-HTTP socket.connect"
                )
            addr = args[1] if len(args) >= 2 else None
            host = str(addr[0]).strip().lower() if isinstance(addr, tuple) and addr else ""
            if _is_ip_literal_iso(host):
                if _host_allowed_iso(host):
                    return
                if _is_non_public_ip_iso(host):
                    raise PermissionError(
                        f"[VeriCrate Sandbox] Blocked SSRF socket.connect to non-public IP {host!r}"
                    )
                return
            if not _host_allowed_iso(host):
                raise PermissionError(
                    f"[VeriCrate Sandbox] Blocked socket.connect to undeclared host {host!r}"
                )
            return

        if event == "http.client.send":
            if network_mode == "none":
                raise PermissionError(
                    "[VeriCrate Sandbox] Blocked http.client.send (permissions.network='none')"
                )
            if network_mode == "read-only-public-apis":
                conn = args[0] if args else None
                data = args[1] if len(args) >= 2 else None
                method = str(c_getattr(conn, "_method", "") or "").upper()
                if method not in ("GET", "HEAD"):
                    raise PermissionError(
                        f"[VeriCrate Sandbox] Blocked non-read-only HTTP method {method or '<raw>'!r} in http.client.send"
                    )
                if not isinstance(data, (bytes, bytearray, memoryview)):
                    raise PermissionError(
                        "[VeriCrate Sandbox] Blocked non-bytes HTTP payload under read-only-public-apis"
                    )
                raw_data = bytes(data)
                if not raw_data.startswith((b"GET ", b"HEAD ")):
                    raise PermissionError(
                        "[VeriCrate Sandbox] Blocked HTTP request body payload under read-only-public-apis"
                    )
                sep_crlf = raw_data.find(b"\r\n\r\n")
                sep_lf = raw_data.find(b"\n\n")
                if sep_crlf != -1 and (sep_lf == -1 or sep_crlf < sep_lf):
                    sep_idx, sep_len = sep_crlf, 4
                elif sep_lf != -1:
                    sep_idx, sep_len = sep_lf, 2
                else:
                    raise PermissionError(
                        "[VeriCrate Sandbox] Blocked incomplete or raw HTTP body chunk under read-only-public-apis"
                    )
                header_blob = raw_data[:sep_idx]
                if http_body_header_re.search(header_blob):
                    raise PermissionError(
                        "[VeriCrate Sandbox] Blocked HTTP request body headers under read-only-public-apis"
                    )
                if sep_idx + sep_len < len(raw_data):
                    raise PermissionError(
                        "[VeriCrate Sandbox] Blocked HTTP request body payload under read-only-public-apis"
                    )
            return

        if event in (
            "socket.getaddrinfo",
            "socket.gethostbyname",
            "socket.gethostbyaddr",
            "http.client.connect",
            "urllib.Request",
        ):
            if network_mode == "none":
                raise PermissionError(
                    f"[VeriCrate Sandbox] Blocked network operation {event!r} (permissions.network='none')"
                )
            if event == "urllib.Request" and len(args) >= 4:
                url_str, data_arg, _headers, method_arg = args[0], args[1], args[2], args[3]
                scheme, host = _parse_url_scheme_host(str(url_str))
                if scheme not in ("http", "https") or not _host_allowed_iso(host):
                    raise PermissionError(
                        f"[VeriCrate Sandbox] Blocked undeclared host {host!r} in urllib.Request"
                    )
                if network_mode == "read-only-public-apis":
                    eff_method = str(method_arg or ("POST" if data_arg is not None else "GET")).upper()
                    if data_arg is not None or eff_method not in ("GET", "HEAD"):
                        raise PermissionError(
                            f"[VeriCrate Sandbox] Blocked non-read-only HTTP method {eff_method!r}"
                        )
            elif event == "http.client.connect" and len(args) >= 2:
                host = str(args[1] or "").lower()
                if not _host_allowed_iso(host):
                    raise PermissionError(
                        f"[VeriCrate Sandbox] Blocked undeclared host {host!r} in http.client.connect"
                    )
            elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr") and len(args) >= 1:
                raw_host = args[0]
                if isinstance(raw_host, (bytes, bytearray)):
                    host = raw_host.decode("utf-8", errors="replace").lower()
                else:
                    host = str(raw_host or "").lower()
                if not _host_allowed_iso(host):
                    raise PermissionError(
                        f"[VeriCrate Sandbox] Blocked undeclared host {host!r} in {event}"
                    )
            return

    return _audit_hook


def _install_audit_hook(
    *,
    fs_mode: str,
    network_mode: str,
    allowed_hosts: frozenset[str],
    allowed_modules: frozenset[str],
    stdlib_prefixes: tuple[str, ...],
    excluded_site_prefixes: tuple[str, ...],
    pack_dir_roots: tuple[str, ...],
    temp_dir_roots: tuple[str, ...],
    pack_dir_abs: str,
    runner_filename: str,
    allowed_local_codes: frozenset[types.CodeType],
    exact_http_conn_types: tuple[type, ...] = (),
    exact_http_handler_types: tuple[type, ...] = (),
    safe_do_open_code: Any = None,
    safe_do_open_ctx: Any = None,
) -> None:
    """Register a completely isolated, unpoisonable PEP 578 audit hook (zero module-global state)."""
    private_audit_globals: dict[str, Any] = {"__builtins__": _make_minimal_priv_builtins()}
    isolated_factory = types.FunctionType(
        _create_isolated_audit_hook.__code__,
        private_audit_globals,
        "_create_isolated_audit_hook",
    )
    write_open_mask = (
        getattr(_real_os, "O_WRONLY", 0)
        | getattr(_real_os, "O_RDWR", 0)
        | getattr(_real_os, "O_CREAT", 0)
        | getattr(_real_os, "O_TRUNC", 0)
        | getattr(_real_os, "O_APPEND", 0)
    )
    hook = isolated_factory(
        fs_mode=fs_mode,
        network_mode=network_mode,
        allowed_hosts=allowed_hosts,
        allowed_modules=allowed_modules,
        stdlib_prefixes=stdlib_prefixes,
        excluded_site_prefixes=excluded_site_prefixes,
        pack_dir_roots=pack_dir_roots,
        temp_dir_roots=temp_dir_roots,
        pack_dir_abs=pack_dir_abs,
        runner_filename=runner_filename,
        allowed_local_codes=allowed_local_codes,
        uncond_blocked_events=AUDIT_UNCONDITIONALLY_BLOCKED_EVENTS,
        uncond_blocked_prefixes=AUDIT_UNCONDITIONALLY_BLOCKED_PREFIXES,
        readonly_blocked_events=AUDIT_READONLY_BLOCKED_EVENTS,
        always_blocked_imports=AUDIT_ALWAYS_BLOCKED_IMPORTS,
        stdlib_internal_only_imports=_STDLIB_INTERNAL_ONLY_IMPORTS,
        no_network_blocked_imports=AUDIT_NO_NETWORK_BLOCKED_IMPORTS,
        secret_path_segments=SECRET_PATH_SEGMENTS,
        secret_path_substrings=SECRET_PATH_SUBSTRINGS,
        excluded_site_dir_names=_EXCLUDED_SITE_DIR_NAMES,
        allowed_frozen_stdlib_prefixes=_ALLOWED_FROZEN_STDLIB_PREFIXES,
        stdlib_module_names=frozenset(getattr(_real_sys, "stdlib_module_names", ())),
        non_public_v4_nets=_NON_PUBLIC_V4_NETS,
        write_open_mask=write_open_mask,
        is_nt=(_real_os.name == "nt"),
        sep=_real_os.sep,
        http_body_header_re=_HTTP_BODY_HEADER_RE,
        dataclass_forbidden_re=_DATACLASS_FORBIDDEN_CODEGEN_RE,
        slash_collapse_re=_SLASH_COLLAPSE_RE,
        url_scheme_auth_re=_URL_SCHEME_AUTH_RE,
        code_type=types.CodeType,
        c_getframe=_real_sys._getframe,
        c_getattr=_real_builtins.getattr,
        c_fspath=_real_os.fspath,
        c_lstat=_real_os.lstat,
        c_readlink=getattr(_real_os, "readlink", None),
        c_is_lnk=_real_stat.S_ISLNK,
        c_getfullpathname=getattr(_real_os.path, "_getfullpathname", None),
        c_getfinalpathname=getattr(_real_os.path, "_getfinalpathname", None),
        c_inet_pton=_C_INET_PTON,
        af_inet=_AF_INET,
        af_inet6=_AF_INET6,
        exact_http_conn_types=exact_http_conn_types,
        exact_http_handler_types=exact_http_handler_types,
        safe_do_open_code=safe_do_open_code,
        safe_do_open_ctx=safe_do_open_ctx,
    )
    _real_sys.addaudithook(hook)


def _build_immutable_builtins_impl(
    mapping: dict[str, Any],
    mapping_proxy_type: Any,
    real_super: Any,
    generic_alias_type: Any,
    real_getattr: Any,
) -> Any:
    real_type = type
    real_isinstance = isinstance
    real_issubclass = issubclass
    real_type_setattr = real_type.__setattr__
    real_type_delattr = real_type.__delattr__

    class _SafeTypeMeta(real_type):
        def __instancecheck__(cls, instance: Any) -> bool:
            if cls is _SafeType:
                return real_isinstance(instance, real_type)
            return real_type.__instancecheck__(cls, instance)

        def __subclasscheck__(cls, subclass: Any) -> bool:
            if cls is _SafeType:
                return real_issubclass(subclass, real_type)
            return real_type.__subclasscheck__(cls, subclass)

        def __call__(cls, *args: Any, **kwargs: Any) -> Any:
            if cls is _SafeType:
                if len(args) == 1 and not kwargs:
                    res = real_type(args[0])
                    if res is real_type or res is _SafeTypeMeta:
                        return _SafeType
                    return res
                return real_type(*args, **kwargs)
            return real_type.__call__(cls, *args, **kwargs)

        def __getitem__(cls, item: Any) -> Any:
            if cls is _SafeType:
                return generic_alias_type(real_type, item)
            cg = real_getattr(cls, "__class_getitem__", None)
            if cg is not None:
                return cg(item)
            raise TypeError(f"type {cls.__name__!r} is not subscriptable")

        def __setattr__(cls, name: str, value: Any) -> None:
            if (
                cls is _SafeType
                or cls is _SafeTypeMeta
                or cls is _FrozenBuiltinsMeta
                or cls is _ImmutableBuiltins
                or cls is _SafeSuper
                or cls is _ReadOnlyClassMeta
            ):
                raise TypeError("[VeriCrate Sandbox] type is read-only")
            return real_type_setattr(cls, name, value)

        def __delattr__(cls, name: str) -> None:
            if (
                cls is _SafeType
                or cls is _SafeTypeMeta
                or cls is _FrozenBuiltinsMeta
                or cls is _ImmutableBuiltins
                or cls is _SafeSuper
                or cls is _ReadOnlyClassMeta
            ):
                raise TypeError("[VeriCrate Sandbox] type is read-only")
            return real_type_delattr(cls, name)

    class _SafeType(real_type, metaclass=_SafeTypeMeta):
        def __setattr__(cls, name: str, value: Any) -> None:
            if (
                cls is _ImmutableBuiltins
                or cls is _FrozenBuiltinsMeta
                or cls is _SafeType
                or cls is _SafeTypeMeta
                or cls is _SafeSuper
                or cls is _ReadOnlyClassMeta
                or real_isinstance(cls, _FrozenBuiltinsMeta)
            ):
                raise TypeError("[VeriCrate Sandbox] __builtins__ type is read-only")
            return real_type_setattr(cls, name, value)

        def __delattr__(cls, name: str) -> None:
            if (
                cls is _ImmutableBuiltins
                or cls is _FrozenBuiltinsMeta
                or cls is _SafeType
                or cls is _SafeTypeMeta
                or cls is _SafeSuper
                or cls is _ReadOnlyClassMeta
                or real_isinstance(cls, _FrozenBuiltinsMeta)
            ):
                raise TypeError("[VeriCrate Sandbox] __builtins__ type is read-only")
            return real_type_delattr(cls, name)

    class _FrozenBuiltinsMeta(_SafeType):
        def __setattr__(cls, name: str, value: Any) -> None:
            raise TypeError("[VeriCrate Sandbox] __builtins__ type is read-only")

        def __delattr__(cls, name: str) -> None:
            raise TypeError("[VeriCrate Sandbox] __builtins__ type is read-only")

    class _ReadOnlyClassMeta(real_type):
        def __setattr__(cls, name: str, value: Any) -> None:
            if cls is _SafeSuper or cls is _ReadOnlyClassMeta:
                raise TypeError("[VeriCrate Sandbox] super is read-only")
            return real_type_setattr(cls, name, value)

        def __delattr__(cls, name: str) -> None:
            if cls is _SafeSuper or cls is _ReadOnlyClassMeta:
                raise TypeError("[VeriCrate Sandbox] super is read-only")
            return real_type_delattr(cls, name)

    class _SafeSuper(real_super, metaclass=_ReadOnlyClassMeta):
        def __new__(cls, *args: Any) -> Any:
            for arg in args:
                if (
                    arg is _ImmutableBuiltins
                    or arg is _FrozenBuiltinsMeta
                    or arg is _SafeType
                    or arg is _SafeTypeMeta
                    or arg is _SafeSuper
                    or arg is _ReadOnlyClassMeta
                    or real_isinstance(arg, _FrozenBuiltinsMeta)
                ):
                    raise TypeError("[VeriCrate Sandbox] __builtins__ type is read-only")
            return real_super.__new__(cls)

    safe_map = dict(mapping)
    safe_map["type"] = _SafeType
    safe_map["super"] = _SafeSuper
    proxy = mapping_proxy_type(safe_map)

    class _ImmutableBuiltins(metaclass=_FrozenBuiltinsMeta):
        __slots__ = ()

        def __getitem__(self, key: str) -> Any:
            return proxy[key]

        def __getattr__(self, name: str) -> Any:
            try:
                return proxy[name]
            except KeyError as exc:
                raise AttributeError(name) from exc

        def __contains__(self, key: object) -> bool:
            return key in proxy

        def __iter__(self) -> Any:
            return iter(proxy)

        def __len__(self) -> int:
            return len(proxy)

        def get(self, key: str, default: Any = None) -> Any:
            return proxy.get(key, default)

        def keys(self) -> Any:
            return proxy.keys()

        def items(self) -> Any:
            return proxy.items()

        def values(self) -> Any:
            return proxy.values()

        def __setitem__(self, key: Any, value: Any) -> None:
            raise TypeError("[VeriCrate Sandbox] __builtins__ is read-only")

        def __delitem__(self, key: Any) -> None:
            raise TypeError("[VeriCrate Sandbox] __builtins__ is read-only")

        def __setattr__(self, name: str, value: Any) -> None:
            raise TypeError("[VeriCrate Sandbox] __builtins__ is read-only")

        def __delattr__(self, name: str) -> None:
            raise TypeError("[VeriCrate Sandbox] __builtins__ is read-only")

    return _ImmutableBuiltins()


def _make_immutable_builtins(mapping: dict[str, Any]) -> Any:
    """Create a non-dict, slotless, immutable builtins object isolated from sandbox_runner globals."""
    private_ns: dict[str, Any] = {
        "__builtins__": _make_minimal_priv_builtins(),
        "__name__": "_vericrate_sandbox_builtins",
    }
    factory = types.FunctionType(
        _build_immutable_builtins_impl.__code__,
        private_ns,
        "_build_immutable_builtins_impl",
    )
    return factory(
        mapping,
        types.MappingProxyType,
        _real_builtins.super,
        types.GenericAlias,
        _real_builtins.getattr,
    )


def _create_isolated_wrappers(
    *,
    fs_mode: str,
    network_mode: str,
    allowed_modules: frozenset[str],
    banned_dunder_attrs: frozenset[str],
    dangerous_module_attrs: frozenset[str],
    module_type: type,
    safe_sys: Any,
    safe_os: Any,
    safe_os_path: Any,
    safe_operator: Any,
    safe_dataclasses: Any,
    safe_shutil: Any,
    safe_urllib: Any,
    safe_urllib_request: Any,
    local_module_compiled: dict[str, tuple[str, Any]],
    sys_modules_dict: dict[str, Any],
    real_import: Any,
    real_open: Any,
    real_getattr: Any,
    real_hasattr: Any,
    real_exec: Any,
) -> tuple[Any, Any, Any, Any, Any, Any, list[Any]]:
    """Build sandbox wrapper callables with private minimal globals (zero sandbox_runner.__dict__ leak)."""
    builtins_holder: list[Any] = [None]
    loaded_locals: dict[str, Any] = {}

    def _safe_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if isinstance(file, int):
            raise PermissionError(f"[VeriCrate Sandbox] Blocked file-descriptor open({file!r})")
        eff_mode = kwargs.get("mode", mode)
        if fs_mode == "read-only" and isinstance(eff_mode, str) and any(
            ch in eff_mode for ch in ("w", "a", "x", "+")
        ):
            raise PermissionError(
                f"[VeriCrate Sandbox] Blocked write open({file!r}, {eff_mode!r}) under read-only policy"
            )
        return real_open(file, mode, *args, **kwargs)

    def _safe_getattr(obj: Any, name: str, *default: Any) -> Any:
        if not isinstance(name, str):
            raise PermissionError("[VeriCrate Sandbox] getattr() attribute name must be a string")
        if name in banned_dunder_attrs or (name.startswith("__") and name.endswith("__")):
            raise PermissionError(f"[VeriCrate Sandbox] Blocked dunder getattr(..., {name!r})")
        if isinstance(obj, module_type) and name in dangerous_module_attrs:
            raise PermissionError(f"[VeriCrate Sandbox] Blocked module getattr(..., {name!r})")
        return real_getattr(obj, name, *default)

    def _safe_hasattr(obj: Any, name: str) -> bool:
        if not isinstance(name, str):
            raise PermissionError("[VeriCrate Sandbox] hasattr() attribute name must be a string")
        if name in banned_dunder_attrs:
            raise PermissionError(f"[VeriCrate Sandbox] Blocked dunder hasattr(..., {name!r})")
        return real_hasattr(obj, name)

    def _safe_import(
        name: str,
        globals_dict: Any = None,
        locals_dict: Any = None,
        fromlist: Any = (),
        level: int = 0,
    ) -> Any:
        if level != 0:
            raise ImportError("[VeriCrate Sandbox] Relative imports are blocked in verify.py")
        top = name.split(".")[0]
        if (
            name not in allowed_modules
            and top not in allowed_modules
            and not name.startswith("encodings.")
        ):
            raise ImportError(
                f"[VeriCrate Sandbox] Module {name!r} is not in Tier 1 verifier allowlist"
            )
        if top == "urllib" and network_mode == "none":
            if name not in ("urllib", "urllib.parse"):
                raise ImportError(
                    f"[VeriCrate Sandbox] Network module {name!r} blocked (permissions.network='none')"
                )
            if fromlist:
                for item in fromlist:
                    if item != "parse" and name == "urllib":
                        raise ImportError(
                            f"[VeriCrate Sandbox] Network submodule 'urllib.{item}' blocked (permissions.network='none')"
                        )
        if name == "sys":
            return safe_sys
        if name == "os":
            return safe_os
        if name == "os.path":
            if fromlist:
                return safe_os_path
            return safe_os
        if name == "operator":
            return safe_operator
        if name == "dataclasses":
            return safe_dataclasses
        if name == "shutil":
            if safe_shutil is None:
                raise ImportError("[VeriCrate Sandbox] shutil blocked under read-only filesystem policy")
            return safe_shutil
        if name == "urllib":
            return safe_urllib
        if name == "urllib.parse":
            if fromlist:
                return safe_urllib.parse
            return safe_urllib
        if name == "urllib.request":
            if safe_urllib_request is None:
                raise ImportError(
                    "[VeriCrate Sandbox] Network module 'urllib.request' blocked (permissions.network='none')"
                )
            if fromlist:
                return safe_urllib_request
            return safe_urllib
        if name == "urllib.error":
            if safe_urllib_request is None:
                raise ImportError(
                    "[VeriCrate Sandbox] Network module 'urllib.error' blocked (permissions.network='none')"
                )
            if fromlist:
                return safe_urllib.error
            return safe_urllib

        # Execute local pack helper modules with the SAME restricted frozen __builtins__
        if name in local_module_compiled:
            existing_mod = loaded_locals.get(name)
            if existing_mod is not None:
                return existing_mod
            mod_file, mod_code = local_module_compiled[name]
            mod = module_type(name)
            mod.__dict__["__builtins__"] = builtins_holder[0]
            mod.__dict__["__file__"] = mod_file
            mod.__dict__["__package__"] = ""
            loaded_locals[name] = mod
            sys_modules_dict[name] = mod
            try:
                real_exec(mod_code, mod.__dict__)
            except BaseException:
                loaded_locals.pop(name, None)
                sys_modules_dict.pop(name, None)
                raise
            return mod

        return real_import(name, globals_dict, locals_dict, fromlist, level)

    def _blocked_home(*_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError("[VeriCrate Sandbox] Blocked home-directory access (.home/.expanduser)")

    def _clean_exec(target_code: Any, sandbox_globals: dict[str, Any]) -> None:
        real_exec(target_code, sandbox_globals)

    return _safe_open, _safe_getattr, _safe_hasattr, _safe_import, _blocked_home, _clean_exec, builtins_holder


def _prepare_sandbox(
    script_path: Path,
    policy: dict[str, Any],
    script_args: list[str],
    *,
    temp_dir: Path | None = None,
) -> tuple[types.CodeType, dict[str, Any], Any]:
    """Prepare isolated sandbox namespace and arm the non-disarmable PEP 578 audit hook."""
    script_resolved = script_path.resolve()
    pack_dir = script_resolved.parent
    fs_mode = str(policy.get("filesystem") or "read-only")
    network_mode = str(policy.get("network") or "none")
    allowed_hosts = frozenset(
        str(h).strip().lower().rstrip(".")
        for h in (policy.get("allowed_hosts") or [])
        if isinstance(h, str) and h.strip()
    )
    timeout_sec = int(policy.get("timeout_sec") or 20)

    # Read and pre-compile verify.py + any local helper .py modules in pack_dir BEFORE arming restrictions
    raw_source = script_resolved.read_text(encoding="utf-8-sig")
    target_code = _real_builtins.compile(raw_source, str(script_resolved), "exec")

    local_mod_paths = _local_pack_module_paths(pack_dir)
    local_module_compiled: dict[str, tuple[str, types.CodeType]] = {}
    for mod_name, mod_path in local_mod_paths.items():
        if mod_path == script_resolved:
            continue
        try:
            mod_src = mod_path.read_text(encoding="utf-8-sig")
            mod_code = _real_builtins.compile(mod_src, str(mod_path), "exec")
            local_module_compiled[mod_name] = (str(mod_path), mod_code)
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
    allowed_local_codes = frozenset(
        [target_code, *(code for _, code in local_module_compiled.values())]
    )

    stdlib_prefixes, excluded_site_prefixes = _collect_stdlib_prefixes()
    pack_dir_abs = _real_os.path.abspath(str(pack_dir))
    pack_dir_roots = tuple(_path_views(str(pack_dir)))
    temp_dir_roots = tuple(_path_views(str(temp_dir.resolve()))) if temp_dir is not None else ()
    local_modules = frozenset(local_module_compiled.keys())

    # Remove sandbox_runner's directory & any site-packages from sys.path (keep stdlib only; local modules load via sandboxed loader)
    runner_dir = _real_os.path.normcase(_real_os.path.abspath(str(Path(__file__).resolve().parent)))
    clean_sys_path: list[str] = []
    for entry in list(_real_sys.path):
        if not entry:
            continue
        norm = _real_os.path.normcase(_real_os.path.abspath(entry))
        if norm == runner_dir:
            continue
        if _has_excluded_site_segment(norm, excluded_site_prefixes):
            continue
        if any(_path_is_under(norm, p) for p in stdlib_prefixes):
            if entry not in clean_sys_path:
                clean_sys_path.append(entry)
    _real_sys.path[:] = clean_sys_path

    # Remove sandbox_runner module reference from sys.modules
    for mod_key in list(_real_sys.modules.keys()):
        if mod_key.endswith("sandbox_runner"):
            _real_sys.modules.pop(mod_key, None)

    script_argv = [str(script_resolved), *script_args]
    _real_sys.argv = list(script_argv)

    # Pre-import all policy-allowed stdlib modules & common encodings BEFORE arming the audit hook
    # so legitimate verifier imports are pure sys.modules cache hits with zero post-arm importlib exec/compile.
    import importlib as _real_importlib

    preimport_targets: list[str] = [
        *sorted(ALWAYS_ALLOWED_MODULES),
        *_PREIMPORT_EXTRA_STDLIB_SUBMODULES,
        *(f"encodings.{enc}" for enc in _PREIMPORT_COMMON_ENCODINGS),
    ]
    if network_mode != "none":
        preimport_targets.extend(sorted(NETWORK_ALLOWED_MODULES))
        preimport_targets.extend(_PREIMPORT_NETWORK_RUNTIME_SUBMODULES)
    if fs_mode != "read-only":
        preimport_targets.extend(sorted(WRITABLE_FS_EXTRA_MODULES))
    for _mod_name in preimport_targets:
        try:
            _real_importlib.import_module(_mod_name)
        except ImportError:
            continue

    # Build restricted module facades BEFORE arming the audit hook so Python 3.11-3.15
    # internal facade dependencies (e.g. dataclasses -> inspect, shutil -> pwd/grp, argparse -> shutil) are resolved safely.
    safe_sys = _build_safe_sys_facade(script_argv)
    safe_os_path = _build_safe_os_path_facade()
    safe_os = _build_safe_os_facade(fs_mode, safe_os_path)
    safe_operator = _build_safe_operator_facade()
    safe_dataclasses = _build_safe_dataclasses_facade()
    safe_shutil = _build_safe_shutil_facade() if fs_mode != "read-only" else None
    if fs_mode == "read-only":
        _patch_argparse_for_readonly()
    (
        safe_urllib,
        safe_urllib_request,
        exact_http_conn_types,
        exact_http_handler_types,
        safe_do_open_code,
        safe_do_open_ctx,
    ) = _build_safe_urllib_facades(network_mode)
    if fs_mode != "read-only":
        import shutil as _real_shutil
        import tempfile as _real_tempfile

        # Force string-path `_rmtree_unsafe` on POSIX so `TemporaryDirectory` cleanup stays strictly
        # path-checked against `temp_dir_roots` without weakening raw `os.open`/fd/`dir_fd` blocks.
        _real_shutil._use_fd_functions = False  # type: ignore[attr-defined]
        if hasattr(_real_shutil, "_rmtree_impl") and hasattr(_real_shutil, "_rmtree_unsafe"):
            _real_shutil._rmtree_impl = _real_shutil._rmtree_unsafe  # type: ignore[attr-defined]
        if hasattr(_real_tempfile, "_rmtree_use_dir_fd"):
            _real_tempfile._rmtree_use_dir_fd = False  # type: ignore[attr-defined]
        if temp_dir is not None:
            _real_tempfile.tempdir = str(temp_dir.resolve())

    # Remove Windows _winapi re-export on Python 3.15 pathlib._os (pathlib._os already falls back when None)
    _pathlib_os = _real_sys.modules.get("pathlib._os")
    if _pathlib_os is not None and hasattr(_pathlib_os, "_winapi"):
        _pathlib_os._winapi = None  # type: ignore[attr-defined]

    # Neuter dangerous module-creation primitives on _imp / _frozen_importlib* BEFORE evicting them
    # from sys.modules so even object-graph/loader-globals recovery cannot instantiate C builtins
    # like _winapi or _posixsubprocess, while preserving acquire_lock/release_lock for cache hits.
    _imp_mod = _real_sys.modules.get("_imp")
    if _imp_mod is not None:
        for _attr in (
            "create_builtin",
            "exec_builtin",
            "create_dynamic",
            "exec_dynamic",
            "init_frozen",
            "get_frozen_object",
            "find_frozen",
            "is_builtin",
            "is_frozen",
            "is_frozen_package",
            "extension_suffixes",
            "source_hash",
            "_fix_co_filename",
        ):
            _imp_mod.__dict__.pop(_attr, None)
    _ibe_mod = _real_sys.modules.get("_frozen_importlib_external")
    if _ibe_mod is not None:
        for _attr in (
            "winreg",
            "marshal",
            "_os",
            "_io",
            "SourceFileLoader",
            "SourcelessFileLoader",
            "ExtensionFileLoader",
            "PathFinder",
            "FileFinder",
            "spec_from_file_location",
            "_get_supported_file_loaders",
        ):
            _ibe_mod.__dict__.pop(_attr, None)
    _ib_mod = _real_sys.modules.get("_frozen_importlib")
    if _ib_mod is not None:
        for _attr in ("BuiltinImporter", "FrozenImporter", "_load", "_load_unlocked"):
            _ib_mod.__dict__.pop(_attr, None)

    # Evict sensitive modules pulled transiently during pre-import / facade construction so any
    # post-hook import attempt triggers the PEP 578 audit hook fail-closed across Python 3.11-3.15.
    evict_prefixes = {
        "inspect",
        "pwd",
        "grp",
        "resource",
        "threading",
        "subprocess",
        "ctypes",
        "_ctypes",
        "marshal",
        "pickle",
        "_pickle",
        "sqlite3",
        "_sqlite3",
        "mmap",
        "zipimport",
        "pkgutil",
        "winreg",
        "_winapi",
        "_posixsubprocess",
        "msvcrt",
        "gc",
        "signal",
        "_signal",
        "importlib",
        "_imp",
        "_frozen_importlib",
        "_frozen_importlib_external",
    }
    if network_mode == "none":
        evict_prefixes.update(
            {
                "socket",
                "_socket",
                "http",
                "http.client",
                "ssl",
                "_ssl",
                "urllib.request",
                "urllib.error",
                "urllib.response",
                "asyncio",
                "selectors",
            }
        )
    if fs_mode == "read-only":
        evict_prefixes.update({"shutil", "tempfile"})
    for _mod_key in list(_real_sys.modules.keys()):
        if _mod_key in evict_prefixes or any(_mod_key.startswith(p + ".") for p in evict_prefixes):
            _real_sys.modules.pop(_mod_key, None)

    # Clear meta_path / path_hooks / path_importer_cache so post-arm imports cannot discover or load
    # new disk/frozen/builtin modules even if importlib objects are reached via sys.modules.
    _real_sys.meta_path[:] = []
    _real_sys.path_hooks[:] = []
    _real_sys.path_importer_cache.clear()

    allowed_modules_set = set(ALWAYS_ALLOWED_MODULES) | set(local_modules)
    if network_mode != "none":
        allowed_modules_set |= NETWORK_ALLOWED_MODULES
    if fs_mode != "read-only":
        allowed_modules_set |= WRITABLE_FS_EXTRA_MODULES
    allowed_modules = frozenset(allowed_modules_set)

    wrapper_priv_ns: dict[str, Any] = {"__builtins__": _make_minimal_priv_builtins()}
    wrapper_factory = types.FunctionType(
        _create_isolated_wrappers.__code__,
        wrapper_priv_ns,
        "_create_isolated_wrappers",
    )
    (
        safe_open,
        safe_getattr,
        safe_hasattr,
        safe_import,
        blocked_home,
        clean_exec,
        builtins_holder,
    ) = wrapper_factory(
        fs_mode=fs_mode,
        network_mode=network_mode,
        allowed_modules=allowed_modules,
        banned_dunder_attrs=BANNED_DUNDER_ATTRS,
        dangerous_module_attrs=DANGEROUS_MODULE_ATTRS,
        module_type=types.ModuleType,
        safe_sys=safe_sys,
        safe_os=safe_os,
        safe_os_path=safe_os_path,
        safe_operator=safe_operator,
        safe_dataclasses=safe_dataclasses,
        safe_shutil=safe_shutil,
        safe_urllib=safe_urllib,
        safe_urllib_request=safe_urllib_request,
        local_module_compiled=local_module_compiled,
        sys_modules_dict=_real_sys.modules,
        real_import=_real_builtins.__import__,
        real_open=_real_builtins.open,
        real_getattr=_real_builtins.getattr,
        real_hasattr=_real_builtins.hasattr,
        real_exec=_real_builtins.exec,
    )

    safe_builtins_dict: dict[str, Any] = {}
    for bname in SAFE_BUILTIN_NAMES:
        if hasattr(_real_builtins, bname):
            safe_builtins_dict[bname] = _real_builtins.getattr(_real_builtins, bname)
    safe_builtins_dict["__import__"] = safe_import
    safe_builtins_dict["open"] = safe_open
    safe_builtins_dict["getattr"] = safe_getattr
    safe_builtins_dict["hasattr"] = safe_hasattr
    frozen_builtins = _make_immutable_builtins(safe_builtins_dict)
    builtins_holder[0] = frozen_builtins

    _apply_posix_rlimits(fs_mode, timeout_sec)

    # Block home-directory / env-var expansion inside the isolated child process
    Path.home = classmethod(blocked_home)  # type: ignore[assignment]
    Path.expanduser = blocked_home  # type: ignore[method-assign]
    _real_os.path.expanduser = blocked_home  # type: ignore[assignment]
    _real_os.path.expandvars = blocked_home  # type: ignore[assignment]

    runner_filename = _real_os.path.normcase(_real_os.path.abspath(__file__))
    _install_audit_hook(
        fs_mode=fs_mode,
        network_mode=network_mode,
        allowed_hosts=allowed_hosts,
        allowed_modules=allowed_modules,
        stdlib_prefixes=stdlib_prefixes,
        excluded_site_prefixes=excluded_site_prefixes,
        pack_dir_roots=pack_dir_roots,
        temp_dir_roots=temp_dir_roots,
        pack_dir_abs=pack_dir_abs,
        runner_filename=runner_filename,
        allowed_local_codes=allowed_local_codes,
        exact_http_conn_types=exact_http_conn_types,
        exact_http_handler_types=exact_http_handler_types,
        safe_do_open_code=safe_do_open_code,
        safe_do_open_ctx=safe_do_open_ctx,
    )

    sandbox_globals: dict[str, Any] = {
        "__builtins__": frozen_builtins,
        "__name__": "__main__",
        "__file__": str(script_resolved),
        "__package__": None,
        "__doc__": None,
    }
    return target_code, sandbox_globals, clean_exec


def run_sandboxed_script(
    script_path: Path,
    policy: dict[str, Any],
    script_args: list[str],
    *,
    temp_dir: Path | None = None,
) -> int:
    target_code, sandbox_globals, clean_exec = _prepare_sandbox(
        script_path, policy, script_args, temp_dir=temp_dir
    )
    try:
        clean_exec(target_code, sandbox_globals)
        return 0
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        _real_sys.stderr.write(f"{code}\n")
        return 1
    except PermissionError as exc:
        _real_sys.stderr.write(f"{exc}\n")
        return 126
    except BaseException as exc:
        reason = _real_builtins.getattr(exc, "reason", None)
        if isinstance(reason, PermissionError):
            _real_sys.stderr.write(f"{reason}\n")
            return 126
        _real_sys.stderr.write(f"[VeriCrate Sandbox] {type(exc).__name__}: {exc}\n")
        return 1


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--script", required=True)
    parser.add_argument("--policy-json", required=True)
    parser.add_argument("--temp-dir", default=None)
    args, remainder = parser.parse_known_args(argv)
    if remainder and remainder[0] == "--":
        remainder = remainder[1:]
    policy = json.loads(args.policy_json)
    temp_dir = Path(args.temp_dir) if args.temp_dir else None
    return run_sandboxed_script(Path(args.script), policy, remainder, temp_dir=temp_dir)


if __name__ == "__main__":
    raise SystemExit(_main())
