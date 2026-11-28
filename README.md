# minchi

**minchi** is a lightweight external tool for Roblox, built with C++ and designed to keep its footprint as small as possible.

The project focuses on performance, a minimal runtime, and a compact executable without relying on large external libraries.

# PLEASE GET OFFSETS.HPP FROM https://offsets.imtheo.lol/ AND PUT IT IN ROOT FOLDER

## Features

- Lightweight native Windows executable
- Minimal dependencies
- Custom runtime
- Configurable settings
- Overlay interface
- Performance-focused design
- Built-in testing tools

## Build

Requirements:
- Windows
- MinGW-w64
- C++17 compatible compiler

Run:

```bat
build.bat
```

## Usage

```text
minchi.exe
minchi.exe --selftest
minchi.exe --chaincheck
```

## Configuration

Settings can be adjusted through `minchi.cfg`. Configuration changes can be reloaded without restarting the application.

## Development

The project includes separate build tools, testing utilities, and rendering tests. It is designed to be easy to build and maintain, with minimal dependencies and a small final binary.

## License

MIT License.

Third-party components retain their respective licenses.
