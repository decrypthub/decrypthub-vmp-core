"""iOS / Darwin ARM64 emulation platform subpackage (inspired by `lycheech33/chomper`)."""
from .frameworks import DEFAULT_IOS_GESTALT, IOSFrameworks
from .objc import ObjcObject, ObjcRuntime
from .syscalls import DarwinSyscallDispatcher

__all__ = [
    "DEFAULT_IOS_GESTALT",
    "DarwinSyscallDispatcher",
    "IOSFrameworks",
    "ObjcObject",
    "ObjcRuntime",
]
