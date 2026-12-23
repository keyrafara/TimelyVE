# shellcheck shell=bash
# Shared by the ISO builders (source it, do not run it).
# Anything unique to one machine must never ship inside the image: every
# machine installed from it would share the same identity. The installer
# generates SSH host keys on the target disk; TLS and the panel login are
# created by the installer or on first boot.

# Per-machine secrets, relative to the image root.
IMAGE_SECRET_RE='^etc/ssh/ssh_host_.*|^etc/cero-ve/(admin\.conf|tls/(cert|key)\.pem)$'

# scrub_image_secrets <rootfs>: remove per-machine secrets before packing.
scrub_image_secrets() {
  local root="$1"
  rm -f "${root}"/etc/ssh/ssh_host_* \
    "${root}/etc/cero-ve/admin.conf" \
    "${root}/etc/cero-ve/tls/cert.pem" \
    "${root}/etc/cero-ve/tls/key.pem"
}

# assert_image_has_no_secrets <image.squashfs>: fail the build when the
# packed image still contains one of them. Checks the finished squashfs,
# not the directory it was made from.
assert_image_has_no_secrets() {
  local image="$1" listing found
  listing="$(unsquashfs -l "$image")" || {
    echo "Error: cannot list ${image}" >&2
    return 1
  }
  found="$(sed -n 's|^squashfs-root/||p' <<<"$listing" | grep -E "$IMAGE_SECRET_RE" || true)"
  if [ -n "$found" ]; then
    echo "Error: per-machine secrets left in ${image}:" >&2
    echo "$found" >&2
    return 1
  fi
}
