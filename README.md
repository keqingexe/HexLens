<div align="center">

<img src="public/hexlens.svg" width="76" height="76" alt="HexLens Logo" />

# HexLens

**Universal Linux & Windows Static File and Security Analysis Studio**  
*Pure Rust (Tauri v2) analysis engine + React / TypeScript / Tailwind CSS v4 Bento UI*

**English** · [Türkçe](README.tr.md)

[![Release](https://img.shields.io/github/v/release/keqingexe/HexLens?style=flat-square&color=3b82f6)](https://github.com/keqingexe/HexLens/releases)
[![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-10b981?style=flat-square)](https://github.com/keqingexe/HexLens/releases)
[![Engine](https://img.shields.io/badge/engine-Pure%20Rust-f97316?style=flat-square)](#)

</div>

---

## Features

- **100% Read-Only & Offline**: Inspected files are never executed — all checks run strictly over a read-only memory buffer using pure Rust libraries (zero external distro CLI dependencies).
- **High-Speed Parallel Engine (`rayon`)**: Analyzes 150–380 MB `.exe`, `.deb`, and `.AppImage` binaries in **1–3 seconds**.
- **45+ File Formats & Extension Spoofing (Magic Bytes) Detection**:
  - **Binaries & Packages**: ELF, PE (`.exe`, `.dll`), Mach-O, WebAssembly (`.wasm`), Java `.class`/`.jar`, Android `.apk`, `.AppImage`, `.deb`, `.rpm`, `.so`, `.msi`, `.lnk`
  - **Documents & Office**: `.pdf` (`/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, `/URI`), `.doc`/`.docx`, `.xls`/`.xlsx`, `.ppt`/`.pptx` (VBA macro `vbaProject.bin` + external template links), `.rtf`, `.odt`
  - **Scripts & Web Code**: `.sh`, `.py`, `.ps1`, `.js`, `.bat`, `.vbs`, `.php`, `.pl`, `.rb`, `.html`, `.svg` (XSS / `<script>` detection)
  - **Archives & Images (Polyglot / Trailing Payloads)**: `.zip`, `.rar`, `.7z`, `.tar.gz`, `.xz`, `.bz2`, `.zst`, `.iso`, `.sqlite`, `.jpg`, `.png`, `.gif`, `.webp` (EOI/IEND trailing data & hidden executable/script detection inside archives)
- **Unified Single-Screen Bento Studio**:
  - Circular **Risk Index (0–100)**, one-click copyable **MD5 / SHA-1 / SHA-256** hashes, **Shannon Entropy** chart, **first 256-byte Hex + ASCII** header inspector, and `0x00–0xFF` **Byte Distribution Histogram**.
  - Filterable **Network & IOC** table, paginated **Strings** explorer, and one-click **JSON Report** export.
- **10 Languages + Auto OS Locale**: English, Türkçe, Deutsch, Русский, Português, Español, Français, 日本語, 한국어, 中文 — automatically launches in your system language (`LANG`/`LC_ALL`).

---

## Downloads (Releases)

Download the latest **Linux** (`.AppImage`, `.deb`, `.rpm`) and **Windows** (`-setup.exe`, `.msi`) installers from the [GitHub Releases](https://github.com/keqingexe/HexLens/releases) page.

---

## Arch Linux — Add to Application Menu

Install the downloaded `HexLens*.AppImage` to `~/.local/bin/hexlens` and register it in your **Arch Linux application menu** (GNOME, KDE Plasma, Hyprland/Rofi/Wofi, etc.) with a single command:

```bash
mkdir -p ~/.local/bin ~/.local/share/applications ~/.local/share/icons/hicolor/scalable/apps && \
cp ~/Downloads/HexLens*.AppImage ~/.local/bin/hexlens && \
chmod +x ~/.local/bin/hexlens && \
curl -fsSL https://raw.githubusercontent.com/keqingexe/HexLens/main/public/hexlens.svg -o ~/.local/share/icons/hicolor/scalable/apps/hexlens.svg && \
cat << 'EOF' > ~/.local/share/applications/hexlens.desktop
[Desktop Entry]
Name=HexLens
Comment=Universal Linux Static File & Security Analysis Studio
Exec=%h/.local/bin/hexlens %f
Icon=hexlens
Terminal=false
Type=Application
Categories=Development;Security;Utility;
StartupWMClass=hexlens
EOF
sed -i "s|%h|$HOME|g" ~/.local/share/applications/hexlens.desktop && \
update-desktop-database ~/.local/share/applications
```

> **Note (Arch Linux AppImage):** If `fuse2` is not installed on your system, run `sudo pacman -S fuse2` to execute AppImages.

---

## Build from Source

### Prerequisites
- **Rust** (`rustup` / `cargo`)
- **Node.js** 20+
- **Linux**: `webkit2gtk-4.1`, `gtk3`, `librsvg`, `libappindicator-gtk3`, `base-devel` (Arch: `sudo pacman -S webkit2gtk-4.1 base-devel curl wget file openssl appmenu-gtk-module libappindicator-gtk3 librsvg`)

### Commands

```bash
git clone https://github.com/keqingexe/HexLens.git
cd HexLens
npm install

# Run in development mode
npm run tauri dev

# Build production bundles (.AppImage, .deb, .rpm / .exe, .msi)
npm run tauri build
```

---

## Publishing a Release (GitHub Actions)

Pushing a `v*` tag automatically triggers `.github/workflows/release.yml` to build and publish **Linux** and **Windows** binaries to GitHub Releases:

```bash
git tag v0.1.0
git push origin v0.1.0
```
