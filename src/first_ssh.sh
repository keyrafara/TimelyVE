#!/bin/sh
# TimelyVE first-boot SSH setup: tries until SSH is there, then never runs again.
set -u
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Before the package is there: it starts SSH at once.
settings() {
  mkdir -p /etc/ssh/sshd_config.d /run/sshd &&
    printf 'PermitRootLogin yes\nPasswordAuthentication yes\nUsePAM no\n' > /etc/ssh/sshd_config.d/99-timelyve.conf
}

installed() {
  [ -x /usr/sbin/sshd ] || return 1
  if [ -d /etc/runlevels ]; then [ -e /etc/init.d/sshd ] || return 1; fi
  # Interrupted in the middle, the program is there and the rest is not.
  if command -v dpkg-query >/dev/null 2>&1; then
    case "$(dpkg-query -W -f '${Status}' openssh-server 2>/dev/null)" in
      ''|'install ok installed'|*' not-installed') ;;
      *) return 1 ;;
    esac
  fi
}

package() {
  installed && return 0
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    # Another apt may be at work. No download hangs forever.
    set -- -qq -o DPkg::Lock::Timeout=120 -o Acquire::Retries=2 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold
    dpkg --force-confdef --force-confold --configure -a
    apt-get "$@" update
    apt-get "$@" -y install openssh-server
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache openssh-server openssh-sftp-server
  elif command -v pacman >/dev/null 2>&1; then
    # Of a system that is always the newest one, a single new package may not
    # fit to the rest.
    [ -d /etc/pacman.d/gnupg ] || { pacman-key --init && pacman-key --populate; } >/dev/null 2>&1
    # Its download runs as another user, which is not possible in every container.
    pacman -Syu --noconfirm --needed --disable-sandbox openssh || pacman -Syu --noconfirm --needed openssh
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive --gpg-auto-import-keys install --no-recommends openssh-server || zypper --non-interactive install openssh
  elif command -v xbps-install >/dev/null 2>&1; then
    # It installs nothing as long as there is a newer one of itself.
    xbps-install -Suy xbps
    xbps-install -Sy openssh
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y openssh-server
  elif command -v yum >/dev/null 2>&1; then
    yum install -y openssh-server
  else
    # Nothing to try again.
    touch /run/timely-ssh-none
    exit 0
  fi
  # An error of another package must not keep SSH away.
  installed
}

start() {
  if [ -f /etc/ssh/sshd_config ] && ! grep -q '^Include /etc/ssh/sshd_config.d' /etc/ssh/sshd_config; then
    sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
    grep -q '^PermitRootLogin' /etc/ssh/sshd_config || echo 'PermitRootLogin yes' >> /etc/ssh/sshd_config
  fi
  ssh-keygen -A >/dev/null 2>&1
  if command -v rc-update >/dev/null 2>&1; then
    rc-update add sshd default 2>/dev/null
    rc-service sshd restart
    return
  fi
  if [ -d /etc/runit/runsvdir/default ]; then
    ln -sfn /etc/sv/sshd /etc/runit/runsvdir/default/sshd
    return
  fi
  if [ ! -d /run/systemd/system ] && [ -x /etc/init.d/ssh ]; then
    /etc/init.d/ssh restart
    return
  fi
  # Where a socket waits for connections, as in Ubuntu 24.04, both work together.
  for unit in ssh sshd; do
    systemctl enable "$unit" 2>/dev/null
    systemctl restart "$unit" 2>/dev/null && return 0
  done
  /usr/sbin/sshd
}

n=0
until settings && package && start; do
  n=$((n + 1))
  pause=$((n * 3))
  [ "$pause" -le 30 ] || pause=30
  # Some containers never get a network.
  [ "$n" -le 30 ] || pause=300
  echo "SSH is not there yet, next try in $pause seconds"
  sleep "$pause"
done
touch /etc/timely-ssh-ready
if command -v rc-update >/dev/null 2>&1; then
  rc-update del timely-ssh-setup default 2>/dev/null
elif [ -d /etc/runit/runsvdir/default ]; then
  rm -f /etc/runit/runsvdir/default/timely-ssh-setup
elif [ ! -d /run/systemd/system ] && [ -d /etc/rc2.d ]; then
  sed -i '/timely-ssh-setup/d' /etc/inittab
else
  rm -f /etc/systemd/system-preset/00-timelyve.preset
  systemctl disable timely-ssh-setup.service 2>/dev/null
fi
exit 0
