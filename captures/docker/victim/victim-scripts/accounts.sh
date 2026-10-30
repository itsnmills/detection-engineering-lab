#!/bin/bash
# Scenario d: real shadow-utils / adduser account-management commands, run as root in the victim.
set -u

useradd -m -s /bin/bash backdoor
useradd -G sudo -s /bin/bash u2
adduser --disabled-password --gecos '' u3
usermod -aG sudo backdoor
gpasswd -a bob sudo
gpasswd -d bob sudo
adduser --system --no-create-home svc1
usermod -aG dialout bob
deluser u3
printf 'NewAlicePass1!\nNewAlicePass1!\n' | passwd alice
