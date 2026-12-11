# Rebuilding the native acceptance fixtures

These are inert sources for offline artifact inspection. The verifier reads compiled files and never starts them. The recorded build used Apple Silicon, Python 3.12.14, Apple clang, and the pinned tool versions below. Use a temporary working directory, copy these four source files plus sym.c there, and install the toolchains in disposable environments. Run this from the temporary directory:

```sh
python3.12 -m venv py
py/bin/pip install 'pyinstaller==6.17.0' 'Nuitka==2.8.9' 'zstandard==0.25.0' 'ziglang==0.14.1'
npm install --prefix js-tools --ignore-scripts pkg@5.8.1 nexe@4.0.0-rc.6 @oven/bun-darwin-aarch64@1.2.0
py/bin/pyinstaller --onefile --noupx --name pyinstaller-first --distpath outputs --workpath pywork first.py
py/bin/python -m nuitka --mode=onefile --output-dir=nuitka --output-filename=nuitka-first --assume-yes-for-downloads first.py
js-tools/node_modules/@oven/bun-darwin-aarch64/bin/bun build --compile first.js --outfile bun-first
js-tools/node_modules/.bin/pkg -t node18-linux-x64 --no-bytecode --public --public-packages '*' -o pkg-first first.js
js-tools/node_modules/.bin/nexe first.js -t linux-x64-14.15.3 -o nexe-first
clang -g -O0 sym.c -o mach-sym
strip -x -o mach-strip mach-sym
cp mach-sym mach-unsigned
codesign --remove-signature mach-unsigned
clang -arch arm64 -arch x86_64 -g -O0 sym.c -o mach-universal
clang -O0 import-only.c -o import-only
py/bin/python -m ziglang cc -target x86_64-linux-musl -g -O0 sym.c -o elf-sym
py/bin/python -m ziglang cc -target x86_64-linux-musl -s -Os sym.c -o elf-strip
py/bin/python -m ziglang cc -target x86_64-windows-gnu -g -O0 sym.c -o pe-sym.exe
py/bin/python -m ziglang cc -target x86_64-windows-gnu -s -Os sym.c -o pe-strip.exe
py/bin/python -m ziglang cc -target x86_64-windows-gnu -g -O0 pe-call.c -o pe-call.exe
```

Use a Python environment with MCPRADAR and its native extras. From the project root run `python tests/acceptance/verify_native_formats.py BUILD_DIRECTORY results.json`. The verifier requires all five packaged binaries and all native comparison inputs. It checks parser offsets, normal and truncated copies, symbol evidence, a negative networking-import control and a statically located call. SHA-256s bind individual builds. Compiler paths, signatures and timestamps can vary on a rebuild.
