#!/usr/bin/env bash
# =============================================================================
#  Local Arch package builder
#
#  Builds a <pkgname>-<ver>-<rel>-<arch>.pkg.tar.zst straight from the current
#  working tree (uncommitted changes included), using packaging/PKGBUILD. The
#  source tarball is generated locally — nothing is fetched from GitHub.
#
#  Usage:
#    ./build-pkg.sh              build the package into ./dist-pkg/
#    ./build-pkg.sh --install    build, then pacman -U the result
#    ./build-pkg.sh --clean      remove ./dist-pkg/ and exit
# =============================================================================
set -euo pipefail

# ── Top-level directory name inside the source tarball. Must match the dir that
#    packaging/PKGBUILD's package()/build() cd's into (i.e. "<TOPDIR>-<ver>"). ──
TOPDIR="QLAM"

# ── Locate the repo (this script lives at the repo root) ──────────────────────
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_SRC="$ROOT/packaging"
OUT="$ROOT/dist-pkg"

# ── Colours ───────────────────────────────────────────────────────────────────
if [[ -t 1 ]]; then
  GREEN='\033[0;32m'; BLUE='\033[0;34m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; RESET='\033[0m'
else
  GREEN=''; BLUE=''; YELLOW=''; RED=''; RESET=''
fi
info() { echo -e "${BLUE}[*]${RESET} $*"; }
ok()   { echo -e "${GREEN}[✓]${RESET} $*"; }
warn() { echo -e "${YELLOW}[!]${RESET} $*"; }
die()  { echo -e "${RED}[✗]${RESET} $*" >&2; exit 1; }

DO_INSTALL=false
for arg in "$@"; do
  case "$arg" in
    --install) DO_INSTALL=true ;;
    --clean)   rm -rf "$OUT"; ok "Removed $OUT"; exit 0 ;;
    -h|--help) sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^#\s\?//'; exit 0 ;;
    *)         die "Unknown option: $arg" ;;
  esac
done

command -v makepkg >/dev/null 2>&1 || die "makepkg not found — run this on Arch (pacman)."
[[ -f "$PKG_SRC/PKGBUILD" ]] || die "Missing $PKG_SRC/PKGBUILD"

# ── Read pkgname / pkgver from the PKGBUILD (single source of truth) ───────────
PKGNAME="$(sed -n 's/^pkgname=//p' "$PKG_SRC/PKGBUILD" | tr -d '"'"'"'"')"
VER="$(sed -n 's/^pkgver=//p' "$PKG_SRC/PKGBUILD" | tr -d '"'"'"'"')"
[[ -n "$PKGNAME" ]] || die "Could not read pkgname from packaging/PKGBUILD"
[[ -n "$VER" ]]     || die "Could not read pkgver from packaging/PKGBUILD"
info "Building $PKGNAME $VER from working tree"

# ── Fresh build directory ─────────────────────────────────────────────────────
BUILD="$OUT/build"
rm -rf "$BUILD" "$OUT/stage"
mkdir -p "$BUILD"

# ── Stage a clean copy of the working tree into "<TOPDIR>-<ver>" ───────────────
STAGE="$OUT/stage/${TOPDIR}-${VER}"
mkdir -p "$STAGE"
if command -v rsync >/dev/null 2>&1; then
  rsync -a \
    --exclude='/packaging' \
    --exclude='/dist-pkg' \
    --exclude='/.git' \
    --exclude='/build' \
    --exclude='venv/' \
    --exclude='__pycache__/' \
    --exclude='/qlamd/target' \
    --exclude='*.pyc' \
    --exclude='*.egg-info/' \
    --exclude='/screenshots' \
    --exclude='/Screenshots' \
    --exclude='*.AppImage' \
    --exclude='.mypy_cache/' \
    --exclude='.pytest_cache/' \
    "$ROOT"/ "$STAGE"/
else
  cp -a "$ROOT"/. "$STAGE"/
  rm -rf "$STAGE/packaging" "$STAGE/dist-pkg" "$STAGE/.git" "$STAGE/build"
  find "$STAGE" -type d -name venv -prune -exec rm -rf {} +
  find "$STAGE" -type d -name __pycache__ -prune -exec rm -rf {} +
  find "$STAGE" -type d -name '*.egg-info' -prune -exec rm -rf {} +
  find "$STAGE" -name '*.pyc' -delete
fi

info "Creating source tarball"
tar czf "$BUILD/${PKGNAME}-${VER}.tar.gz" -C "$OUT/stage" "${TOPDIR}-${VER}"
rm -rf "$OUT/stage"

# ── Assemble the makepkg working dir: PKGBUILD + any install/aux files ─────────
for f in "$PKG_SRC"/*; do
  [[ "$(basename "$f")" == PKGBUILD ]] && continue
  cp "$f" "$BUILD/"
done
cp "$PKG_SRC/PKGBUILD" "$BUILD/"
# Pin pkgver to the version we just built, in the build copy and in
# packaging/PKGBUILD too, so the source PKGBUILD never lags behind the package.
sed -i "s/^pkgver=.*/pkgver=${VER}/" "$BUILD/PKGBUILD"
if ! grep -qx "pkgver=${VER}" "$PKG_SRC/PKGBUILD"; then
    sed -i "s/^pkgver=.*/pkgver=${VER}/" "$PKG_SRC/PKGBUILD"
    info "packaging/PKGBUILD pkgver -> ${VER}"
fi

# ── Build ─────────────────────────────────────────────────────────────────────
info "Running makepkg ..."
( cd "$BUILD" && makepkg -f --noconfirm )

# ── aarch64: the same sources, built in an Arch Linux ARM root ───────────────
#    (MazeLinux/tools/aarch64-build.sh). Skipped until that root is set up;
#    MAZE_NO_AARCH64=1 skips it on purpose. A failure here keeps the x86_64
#    package and is reported at the end.
AARCH64_TOOL="$ROOT/../MazeLinux/tools/aarch64-build.sh"
AARCH64_FAILED=0
if [[ "${MAZE_NO_AARCH64:-0}" != 1 ]]; then
  if [[ -x "$AARCH64_TOOL" ]] && "$AARCH64_TOOL" ready; then
    "$AARCH64_TOOL" build "$BUILD" "$OUT" || AARCH64_FAILED=1
  else
    warn "aarch64 skipped — set the ARM root up once: MazeLinux/tools/aarch64-build.sh setup"
  fi
fi

# ── Collect the artifacts ─────────────────────────────────────────────────────
PKG="$(find "$BUILD" -maxdepth 1 -name '*.pkg.tar.zst' ! -name '*-debug-*' -print -quit)"
[[ -n "$PKG" ]] || die "makepkg finished but produced no .pkg.tar.zst"
# Move every produced package (incl. debug) + the source tarball into dist-pkg/.
find "$BUILD" -maxdepth 1 -name '*.pkg.tar.zst' -exec mv -f {} "$OUT/" \;
mv -f "$BUILD/${PKGNAME}-${VER}.tar.gz" "$OUT/"
FINAL="$OUT/$(basename "$PKG")"
rm -rf "$BUILD"

ok "Package ready: $FINAL"
echo "    Source:  $OUT/${PKGNAME}-${VER}.tar.gz"

if $DO_INSTALL; then
  info "Installing with pacman ..."
  sudo pacman -U --noconfirm "$FINAL"
  ok "Installed $PKGNAME $VER"
else
  echo "    Install: sudo pacman -U \"$FINAL\""
fi

if [[ "$AARCH64_FAILED" == 1 ]]; then
  warn "the aarch64 build FAILED (x86_64 package above is fine) — see the log"
  exit 1
fi
