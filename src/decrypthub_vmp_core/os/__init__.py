"""Hackable Python Platform Layer (`os/`) inspired by `chomper` and `unidbg`.

Subpackages:
- `vfs`: Programmable Virtual File System (`VirtualFS`) with dynamic `/proc/self/*`,
  `/system/build.prop`, deterministic `/dev/urandom`, host directory mounts & virtual FD table.
- `android`: Bionic system properties, 60+ table-driven Linux ARM64 `svc #0` syscalls,
  `AndroidSysrootLinker` (real `libc.so`/`libc++_shared.so` + `PT_TLS`), extended JNI slots
  with Live RPC fallback, and streaming OpenSSL/zlib/FILE/libc hooks.
- `ios`: `ObjcRuntime` (`NSString`/`NSData`/`NSArray`/`NSDictionary`/`NSBundle`/`UIDevice`/etc.),
  CommonCrypto streaming `CCCryptor*`, Keychain mock, `MGCopyAnswer`, CoreFoundation, and
  Darwin ARM64 `svc #0x80` + Mach trap dispatcher.
"""
from .vfs import VirtualFD, VirtualFS, pack_darwin_stat64, pack_linux_arm64_stat

__all__ = [
    "VirtualFD",
    "VirtualFS",
    "pack_darwin_stat64",
    "pack_linux_arm64_stat",
]
