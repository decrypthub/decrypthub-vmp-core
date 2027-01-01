"""Android / Bionic ARM64 emulation platform subpackage."""
from .hooks import register_android_hooks
from .jni_ext import install_extended_jni_slots
from .linker import AndroidSysrootLinker, setup_bionic_tls
from .properties import DEFAULT_ANDROID_PROPERTIES, AndroidSystemProperties
from .pthreads import PthreadManager
from .syscalls import LinuxSyscallDispatcher

__all__ = [
    "AndroidSysrootLinker",
    "AndroidSystemProperties",
    "DEFAULT_ANDROID_PROPERTIES",
    "LinuxSyscallDispatcher",
    "PthreadManager",
    "install_extended_jni_slots",
    "register_android_hooks",
    "setup_bionic_tls",
]
