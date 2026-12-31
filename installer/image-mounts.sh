# shellcheck shell=bash
# Shared by the ISO builders (source it, do not run it).
# mmdebstrap and the chroots mount /sys, /proc and more below the root of an
# image. What is still mounted there would be packed into the image, and rm
# would go into it: it is of the machine that builds.

# mounts_below <dir>: mount points at or below it, the latest first. One that is
# hidden by a later one at the same place is there as well.
mounts_below() {
  local dir path
  dir="$(readlink -f "$1")" || return 0
  while read -r _ _ _ _ path _; do
    path="$(printf '%b' "$path")"
    case "$path/" in "$dir"/*) printf '%s\n' "$path" ;; esac
  done < /proc/self/mountinfo | tac
}

# unmount_below <dir>: take all of them away, or fail and say what is left.
unmount_below() {
  local dir="$1" path left gone=1
  while left="$(mounts_below "$dir")"; [ -n "$left" ] && [ "$gone" = 1 ]; do
    # What shares with the host would be taken away there as well. One that is
    # hidden cannot be told so, nor taken away, before the later one is gone.
    while read -r path; do mount --make-private "$path" 2>/dev/null || true; done <<<"$left"
    gone=0
    while [ "$gone" = 0 ] && read -r path; do
      if umount "$path" 2>/dev/null || umount -l "$path" 2>/dev/null; then gone=1; fi
    done <<<"$left"
  done
  [ -n "$left" ] || return 0
  echo "Error: still mounted below ${dir}:" >&2
  echo "$left" >&2
  return 1
}

# remove_root <dir>: only when nothing is mounted there any more.
remove_root() {
  unmount_below "$1" && rm -rf --one-file-system "$1"
}

# assert_image_has_no_host <image.squashfs>: /sys and /proc are there and empty.
assert_image_has_no_host() {
  local image="$1" dir listing
  for dir in sys proc; do
    listing="$(unsquashfs -l -d '' "$image" "$dir")" || {
      echo "Error: cannot list /${dir} in ${image}" >&2
      return 1
    }
    listing="$(grep "^/${dir}" <<<"$listing" || true)"
    if [ "$listing" != "/${dir}" ]; then
      echo "Error: /${dir} in ${image} is not an empty directory:" >&2
      head -n 5 <<<"${listing:-(it is missing)}" >&2
      return 1
    fi
  done
}
