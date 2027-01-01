# `dh_dynarmic` — Optional High-Speed ARM64 JIT Plugin for `decrypthub-vmp-core`

This standalone C++20 CMake project builds the optional runtime-loadable `dh_dynarmic` shared library (`dh_dynarmic.dll` / `libdh_dynarmic.so` / `libdh_dynarmic.dylib`) that implements the 16-function C-ABI (`include/dh_dynarmic.h`, ABI version `1`) consumed dynamically via `LoadLibraryExW` / `dlopen` by `dh_vmp_native`.

## Why Runtime-Loadable?

- **Zero C++ dependency for standard installs**: `pip install decrypthub-vmp-core` and `cargo build --release` stay lightweight, zero-dependency, and universal via Unicorn 2 (`unicorn2-arm64`).
- **Optional 10×–30× L0 throughput**: Drop the compiled `dh_dynarmic` shared library into `~/.decrypthub/native/` (or point `DH_DYNARMIC_LIB` to it) and `NativeEmuSession(backend="auto")` automatically switches pure L0 hot loops onto Dynarmic while seamlessly keeping Unicorn 2 for L1/L2 tracing, boundary callbacks, checkpoints, and SSA decompilation.

## Building Locally

Requires CMake 3.20+, a C++20 compiler (MSVC 2022 / Clang 16+ / GCC 12+), and Ninja or Visual Studio generator.

```bash
cmake -S native/dynarmic_bridge -B build-dynarmic -DCMAKE_BUILD_TYPE=Release
cmake --build build-dynarmic --config Release --parallel
```

Copy the resulting shared library into `~/.decrypthub/native/` (or run `dh-vmp install-dynarmic` when prebuilt GitHub Release artifacts are published):

- Windows: `build-dynarmic/Release/dh_dynarmic.dll` -> `%USERPROFILE%\.decrypthub\native\dh_dynarmic.dll`
- Linux: `build-dynarmic/libdh_dynarmic.so` -> `~/.decrypthub/native/libdh_dynarmic.so`
- macOS: `build-dynarmic/libdh_dynarmic.dylib` -> `~/.decrypthub/native/libdh_dynarmic.dylib`

Verify detection:

```bash
dh-vmp info
```
