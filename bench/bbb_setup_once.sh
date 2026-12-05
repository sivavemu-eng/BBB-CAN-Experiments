#!/bin/bash
# Run once on the BBB (as root), after bbb_net.sh succeeds: packages for the experiments.
echo "deb http://archive.debian.org/debian jessie main contrib non-free" > /etc/apt/sources.list
A="-o Acquire::Check-Valid-Until=false -o APT::Get::AllowUnauthenticated=true"
apt-get $A update
apt-get $A install -y --force-yes can-utils python3-numpy
python3 --version; python3 -c "import numpy; print('numpy', numpy.__version__)"; which candump
