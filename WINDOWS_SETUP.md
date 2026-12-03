# Windows Setup Guide

The engine is standard C++17 with no external libraries, so it builds with Visual Studio, MinGW-w64 or WSL.
Pick **one** option.

---

## Option 1: Visual Studio 2022 (recommended)

1. Install **Visual Studio 2022 Community** from https://visualstudio.microsoft.com/downloads/ and select the
   **Desktop development with C++** workload (it includes CMake).
2. **File → Open → Folder…** and select the `Scalable-Deep-Packet-Inspection` folder. Visual Studio detects
   `CMakeLists.txt` automatically; no extra configuration file is needed.
3. Choose the **x64-Release** configuration in the toolbar, then **Build → Build All**.
4. **Test → Run CTests** runs the unit and end-to-end tests (the end-to-end test needs Python 3 on the PATH).

Or from the **Developer PowerShell for VS 2022**:

```powershell
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
.\build\Release\dpi_engine.exe test_dpi.pcap output.pcap --block-app YouTube
```

---

## Option 2: MinGW-w64 (GCC) via MSYS2

1. Install MSYS2 from https://www.msys2.org/, open **MSYS2 UCRT64** and run:

   ```bash
   pacman -Syu
   pacman -S mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja
   ```

2. Add `C:\msys64\ucrt64\bin` to your **Path** (Win+R → `sysdm.cpl` → Advanced → Environment Variables), then
   open a **new** terminal.
3. Build:

   ```cmd
   cmake -S . -B build -G Ninja
   cmake --build build
   build\dpi_engine.exe test_dpi.pcap output.pcap
   ```

   Without CMake:

   ```cmd
   g++ -std=c++17 -O2 -pthread -Iinclude -o dpi_engine.exe src/*.cpp
   ```

---

## Option 3: WSL (Ubuntu)

```powershell
wsl --install          # PowerShell as Administrator, then restart
```

In the Ubuntu terminal:

```bash
sudo apt update && sudo apt install -y build-essential cmake python3
cd /mnt/c/path/to/Scalable-Deep-Packet-Inspection
cmake -S . -B build && cmake --build build -j
ctest --test-dir build --output-on-failure
./build/dpi_engine test_dpi.pcap output.pcap --block-app YouTube
```

---

## Option 4: VS Code

Install the **C/C++** and **CMake Tools** extensions plus a compiler (Option 1 or 2), open the folder, and use
**CMake: Build** from the command palette (`Ctrl+Shift+P`).

---

## Using your own captures

1. Capture with Wireshark (https://www.wireshark.org/download.html).
2. **File → Save As…** and pick **Wireshark/tcpdump/… - pcap**. The default pcapng format is rejected; convert an
   existing file with `editcap -F pcap in.pcapng out.pcap`.
3. `dpi_engine.exe my_capture.pcap filtered.pcap --block-app YouTube --log-file events.csv`

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `'cmake' / 'cl' is not recognized` | Use the *Developer PowerShell for VS 2022*, or add MSYS2's `bin` folder to Path and open a new terminal. |
| `this is a pcapng file` | Convert with `editcap -F pcap in.pcapng out.pcap`, or save as pcap in Wireshark. |
| `cannot open output file` | The file is open in another program (e.g. Wireshark); close it or choose another name. |
| `end_to_end` test not listed | Python 3 was not found when running CMake; install it and re-run `cmake -S . -B build`. |
| `undefined reference to pthread_*` (MinGW, manual build) | Add `-pthread` to the g++ command. |
