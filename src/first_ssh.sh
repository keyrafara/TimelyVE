#!/bin/sh
# TimelyVE first-boot SSH setup: tries until SSH is there, then never runs again.
set -u
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# What starts the services here, by what runs: SSH of Debian brings a folder of runit
# along, and others bring units for a systemd that is not there.
if [ -d /run/systemd/system ]; then init=systemd
elif command -v rc-update >/dev/null 2>&1; then init=openrc
elif grep -q '^runit' /proc/1/comm; then init=runit
elif [ -f /etc/inittab ] && [ -d /etc/rc2.d ]; then init=sysv
else init=none
fi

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
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Q openssh >/dev/null 2>&1
  elif command -v rpm >/dev/null 2>&1; then
    rpm -q openssh-server >/dev/null 2>&1 || rpm -qf /usr/sbin/sshd >/dev/null 2>&1
  elif command -v xbps-query >/dev/null 2>&1; then
    [ "$(xbps-query -p state openssh 2>/dev/null)" = installed ]
  elif command -v apk >/dev/null 2>&1; then
    apk info -e openssh-server >/dev/null 2>&1
  fi
}

# Whether pacman has a key of its own and trusts those of Arch. The folder alone says
# nothing: it is also there when that was interrupted.
keys_ready() {
  gpg --homedir /etc/pacman.d/gnupg --no-permission-warning --batch --list-secret-keys --with-colons 2>/dev/null | grep -q '^sec:' &&
    gpg --homedir /etc/pacman.d/gnupg --no-permission-warning --batch --list-keys --with-colons 2>/dev/null | grep -q '^pub:f:'
}

forget_keys() {
  gpgconf --homedir /etc/pacman.d/gnupg --kill all 2>/dev/null
  rm -rf /etc/pacman.d/gnupg
}

keys() {
  # Images have a service for it, which starts together with this one. Two at once
  # break the keys for good, so this waits for it.
  if [ $init = systemd ] && systemctl cat pacman-init.service >/dev/null 2>&1; then
    timeout 300 systemctl start pacman-init.service || systemctl stop pacman-init.service
  fi
  keys_ready && return
  echo "The keys of pacman are not ready and are made anew"
  forget_keys
  pacman-key --init && pacman-key --populate && keys_ready
}

again=
with_pacman() {
  keys || return
  # What was interrupted leaves its lock, and nobody else takes it away.
  cat /proc/[0-9]*/comm 2>/dev/null | grep -qx pacman || rm -f /var/lib/pacman/db.lck
  # Of a system that is always the newest one, a single new package may not fit to
  # the rest. Its download runs as another user, which is not possible in every
  # container.
  log=/run/timely-pacman.log
  { LC_ALL=C pacman -Syu --noconfirm --needed --disable-sandbox ${again:+"--overwrite=*"} openssh || LC_ALL=C pacman -Syu --noconfirm --needed ${again:+"--overwrite=*"} openssh; } > $log 2>&1
  failed=$?
  cat $log
  # Files of a try that was interrupted, which belong to no package yet.
  if grep -q 'exists in filesystem' $log; then again=yes; fi
  # Not without a network, where the keys are not to blame.
  if [ $failed != 0 ] && grep -qE 'error:.*(signature|PGP|GPG| key)' $log; then
    echo "pacman does not trust its keys, they are made anew for the next try"
    forget_keys
  fi
  rm -f $log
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
    with_pacman
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive --gpg-auto-import-keys install --no-recommends openssh-server || zypper --non-interactive install openssh
  elif command -v xbps-install >/dev/null 2>&1; then
    # It installs nothing as long as there is a newer one of itself.
    xbps-install -Suy xbps
    xbps-install -Sy openssh
  elif command -v dnf >/dev/null 2>&1; then
    # A slow server for the list of mirrors kept one try busy for six minutes.
    dnf --setopt=timeout=20 --setopt=retries=2 install -y openssh-server
  elif command -v yum >/dev/null 2>&1; then
    yum --setopt=timeout=20 --setopt=retries=2 install -y openssh-server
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
  case $init in
    openrc)
      rc-update add sshd default 2>/dev/null
      rc-service sshd restart
      return ;;
    runit)
      ln -sfn /etc/sv/sshd /etc/runit/runsvdir/default/sshd
      return ;;
    sysv)
      # By themselves some leave it switched off.
      update-rc.d ssh enable 2>/dev/null
      /etc/init.d/ssh restart
      return ;;
  esac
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
# The file is the last step: a container that is stopped before does this again.
case $init in
  openrc) rc-update del timely-ssh-setup default 2>/dev/null ;;
  runit) rm -f /etc/runit/runsvdir/default/timely-ssh-setup ;;
  sysv) sed -i '/timely-ssh-setup/d' /etc/inittab ;;
  *)
    rm -f /etc/systemd/system-preset/00-timelyve.preset
    systemctl disable timely-ssh-setup.service 2>/dev/null ;;
esac
touch /etc/timely-ssh-ready
exit 0
