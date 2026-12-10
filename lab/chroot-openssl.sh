#!/bin/sh
exec sudo chroot "$HOME/pqc-migration/buildroot/output/target" /usr/bin/openssl "$@"
