<div align="center">

<img src="public/hexlens.svg" width="76" height="76" alt="HexLens Logo" />

# HexLens

**Evrensel Linux & Windows Statik Dosya ve Güvenlik Analiz Stüdyosu**  
*Saf Rust (Tauri v2) analiz motoru + React / TypeScript / Tailwind CSS v4 Bento arayüzü*

[English](README.md) · **Türkçe**

[![Release](https://img.shields.io/github/v/release/keqingexe/HexLens?style=flat-square&color=3b82f6)](https://github.com/keqingexe/HexLens/releases)
[![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-10b981?style=flat-square)](https://github.com/keqingexe/HexLens/releases)
[![Engine](https://img.shields.io/badge/engine-Pure%20Rust-f97316?style=flat-square)](#)

</div>

---

## Özellikler

- **%100 Salt-Okunur ve Çevrimdışı**: İncelenen hiçbir dosya çalıştırılmaz; tüm analiz yalnızca salt-okunur bellek tamponu üzerinden saf Rust kütüphaneleriyle yürütülür (harici dağıtım araçlarına bağımlı değildir).
- **Yüksek Hızlı Paralel Motor (`rayon`)**: 150–380 MB boyutundaki `.exe`, `.deb` ve `.AppImage` dosyalarını **1–3 saniye** içinde analiz eder.
- **45+ Dosya Formatı & Uzantı Sahteciliği (Magic Bytes) Tespiti**:
  - **İkili Dosyalar & Paketler**: ELF, PE (`.exe`, `.dll`), Mach-O, WebAssembly (`.wasm`), Java `.class`/`.jar`, Android `.apk`, `.AppImage`, `.deb`, `.rpm`, `.so`, `.msi`, `.lnk`
  - **Belgeler & Ofis**: `.pdf` (`/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, `/URI`), `.doc`/`.docx`, `.xls`/`.xlsx`, `.ppt`/`.pptx` (VBA makro `vbaProject.bin` + harici şablon), `.rtf`, `.odt`
  - **Betikler & Web Kodları**: `.sh`, `.py`, `.ps1`, `.js`, `.bat`, `.vbs`, `.php`, `.pl`, `.rb`, `.html`, `.svg` (XSS / `<script>` tespiti)
  - **Arşiv & Görsel (Polyglot / Gizli Yük)**: `.zip`, `.rar`, `.7z`, `.tar.gz`, `.xz`, `.bz2`, `.zst`, `.iso`, `.sqlite`, `.jpg`, `.png`, `.gif`, `.webp` (EOI/IEND sonrası gizli veri & arşiv içi çalıştırılabilir/betik taraması)
- **Tek Ekranlı Modern Bento Arayüz**:
  - Dairesel **Risk Endeksi (0–100)**, tek tıkla kopyalanabilir **MD5 / SHA-1 / SHA-256** özetleri, **Shannon Entropi** grafiği, **ilk 256 bayt Hex + ASCII** önizlemesi ve `0x00–0xFF` **Bayt Dağılımı Histogramı**.
  - Filtrelenebilir **Ağ & IOC** tablosu, sayfalamalı **Strings** tablosu ve tek tıkla **JSON Rapor** dışa aktarımı.
- **10 Dil + Otomatik Sistem Dili**: Türkçe, English, Deutsch, Русский, Português, Español, Français, 日本語, 한국어, 中文 — ilk açılışta sistem dilini (`LANG`/`LC_ALL`) otomatik algılar.

---

## İndirme (Releases)

En güncel **Linux** (`.AppImage`, `.deb`, `.rpm`) ve **Windows** (`-setup.exe`, `.msi`) paketlerini [GitHub Releases](https://github.com/keqingexe/HexLens/releases) sayfasından indirebilirsiniz.

---

## Arch Linux — Uygulama Menüsüne Ekleme

İndirdiğiniz `HexLens*.AppImage` dosyasını `~/.local/bin/hexlens` konumuna kurup **Arch Linux uygulama menüsüne** (GNOME, KDE Plasma, Hyprland/Rofi/Wofi vb.) tek komutla eklemek için:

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

> **Not (Arch Linux AppImage):** Sisteminizde `fuse2` yüklü değilse AppImage çalıştırmak için `sudo pacman -S fuse2` kurmanız yeterlidir.

---

## Kaynaktan Derleme

### Gereksinimler
- **Rust** (`rustup` / `cargo`)
- **Node.js** 20+
- **Linux**: `webkit2gtk-4.1`, `gtk3`, `librsvg`, `libappindicator-gtk3`, `base-devel` (Arch: `sudo pacman -S webkit2gtk-4.1 base-devel curl wget file openssl appmenu-gtk-module libappindicator-gtk3 librsvg`)

### Geliştirme & Derleme Komutları

```bash
git clone https://github.com/keqingexe/HexLens.git
cd HexLens
npm install

# Geliştirme modunda çalıştır
npm run tauri dev

# Üretim paketlerini derle (.AppImage, .deb, .rpm / .exe, .msi)
npm run tauri build
```

---

## Yeni Release Yayınlama (GitHub Actions)

`v*` formatında bir etiket (tag) pushlandığında `.github/workflows/release.yml` otomatik olarak hem **Linux** hem **Windows** için derleme yapar ve GitHub Release oluşturur:

```bash
git tag v0.1.0
git push origin v0.1.0
```
