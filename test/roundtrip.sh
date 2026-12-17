#!/bin/sh
# roundtrip.sh - tree -> f2fs image -> tree
#
#   mkfs.f2fs makes an empty image, f2fs_pack (the sload.f2fs of this repository) fills it from a
#   directory, f2fs_extract unpacks it again; the tree that comes out must be the one that went in
#   (file contents, file types, symlink targets, empty files and directories).
#
# The directory holds the cases that went wrong before:
#   app/holey.bin   8 MiB + 4 KiB, the last 4 KiB are zeros, so f2fs_pack leaves a hole at the end
#                   of a file that needs the indirect nodes. f2fs_extract used i_inline_xattr_size
#                   on an image without the flexible_inline_xattr feature (it is not stored there,
#                   the inode reserves 50 slots) and took the wrong block for the tail.
#   small files, files with names of a different length, nested directories, symlinks, an empty file
#   and an empty directory: inline data and inline dentries.
#
# usage:  test/roundtrip.sh BUILD_DIR      BUILD_DIR has f2fs_extract and f2fs_pack
# needs:  mkfs.f2fs (package f2fs-tools), diff, head, dd, truncate
# exit:   0 passed, 1 failed, 77 skipped (no mkfs.f2fs)

set -u
build=${1:-build}
extract=$build/f2fs_extract
pack=$build/f2fs_pack

if ! command -v mkfs.f2fs > /dev/null 2>&1; then
  echo "SKIP: mkfs.f2fs is not installed (package f2fs-tools)"
  exit 77
fi
for t in "$extract" "$pack"; do
  [ -x "$t" ] || { echo "FAIL: $t is missing, build first"; exit 1; }
done

work=$(mktemp -d "${TMPDIR:-/tmp}/f2fs-roundtrip.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT HUP INT TERM
src=$work/src
out=$work/out
img=$work/rt.img
mkdir -p "$src/app/sub/deeper" "$src/etc" "$src/empty_dir" "$out"

# --- the tree ---------------------------------------------------------------------------------
head -c 8388608 /dev/urandom > "$src/app/holey.bin"
dd if=/dev/zero bs=4096 count=1 2> /dev/null >> "$src/app/holey.bin"
head -c 3000000 /dev/urandom > "$src/app/big.bin"
head -c 40000 /dev/urandom > "$src/app/sub/medium.bin"
head -c 3000 /dev/urandom > "$src/app/sub/deeper/inline_fits.bin"
printf 'x' > "$src/etc/one_byte"
printf 'ro.test=1\nro.name=roundtrip\n' > "$src/etc/build.prop"
: > "$src/etc/empty_file"
i=1
while [ "$i" -le 12 ]; do
  printf 'file %s\n' "$i" > "$src/etc/name_$(printf '%0*d' "$i" "$i")"
  i=$((i + 1))
done
ln -s ../app/sub/medium.bin "$src/etc/link_relative"
ln -s /system/etc/build.prop "$src/etc/link_absolute"
ln -s no_such_target "$src/etc/link_dangling"

# --- the image --------------------------------------------------------------------------------
truncate -s 128M "$img" || exit 1
if ! mkfs.f2fs -f -l roundtrip "$img" > "$work/mkfs.log" 2>&1; then
  echo "FAIL: mkfs.f2fs"
  cat "$work/mkfs.log"
  exit 1
fi
if ! "$pack" -f "$src" -t / -T 1230768000 -P "$img" > "$work/pack.log" 2>&1; then
  echo "FAIL: f2fs_pack"
  tail -5 "$work/pack.log"
  exit 1
fi
# a failed allocation inside the image does not make f2fs_pack exit with an error
if grep -q 'ASSERT\|Can.t find free block' "$work/pack.log"; then
  echo "FAIL: f2fs_pack could not fill the image"
  tail -3 "$work/pack.log" | tr '\r' '\n'
  exit 1
fi

# --- and back ---------------------------------------------------------------------------------
if ! "$extract" -q "$img" "$out" > "$work/extract.log" 2>&1; then
  echo "FAIL: f2fs_extract"
  tail -5 "$work/extract.log"
  exit 1
fi

if diff -r --no-dereference "$src" "$out" > "$work/diff.txt" 2>&1; then
  echo "PASS: the tree that came out is the tree that went in ($(find "$src" | wc -l) entries)"
  exit 0
fi
echo "FAIL: the extracted tree differs from the source tree"
head -10 "$work/diff.txt"
exit 1
