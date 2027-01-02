#!/usr/bin/env bash
#
# Set up an experiment node: kernel, packages, libbpf, SSH keys, and the repo.
# If the kernel is too old, the script upgrades it and reboots; run the script
# again after the reboot to finish the setup.
#
# Run it as a file, or paste all of it into a terminal. The parentheses run
# everything in a subshell, so variables and "exit" don't affect the terminal.

(
MIN_KERNEL="7.0"
LIBBPF_VERSION="1.8.0"
WORK_DIR="/mydata"
REPO_NAME="ebpf"
SSH_DIR="$HOME/.ssh"
SSH_EMAIL="1293516092@qq.com"
# node0's public key; lets node0 log in to every node that runs this script.
# Update it when a new experiment gives node0 a new key.
NODE0_PUBKEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBjFmmgi38lNO8Dc9tNsI9G+ZO2UZHvPRzPInk6r2PkS 1293516092@qq.com"

PACKAGES=(
    # eBPF toolchain
    clang llvm libbpf-dev
    # Newer compiler (installed alongside the default clang) and bpftool
    clang-20 llvm-20 linux-tools-generic-hwe-24.04
    # libbpf build dependencies
    libelf-dev zlib1g-dev pkg-config
    # Build tools
    cmake g++ make
    # RPC, for the test
    libthrift-dev thrift-compiler
    # RDMA
    libibverbs-dev ibverbs-providers ibverbs-utils perftest
    # Python
    python3-pip python3-pandas python3-matplotlib
    # Utilities. The tests set up the network card with ethtool
    ethtool git openssh-client wget
)

sudo apt-get update

# Upgrade the kernel if it is older than MIN_KERNEL
kernel="$(uname -r)"
if dpkg --compare-versions "${kernel%%-*}" lt "$MIN_KERNEL"; then
    echo "Kernel $kernel is older than $MIN_KERNEL; installing the HWE kernel."
    sudo apt-get install -y --install-recommends linux-generic-hwe-24.04
    echo "Rebooting. Run this script again afterwards to finish the setup."
    sudo reboot
    exit 0
fi

sudo apt-get install -y "${PACKAGES[@]}"

# Ubuntu's libbpf is too old for recent eBPF features; build a newer one
installed_libbpf="$(PKG_CONFIG_PATH=/usr/local/lib/pkgconfig pkg-config --modversion libbpf || true)"
if [[ "$installed_libbpf" != "$LIBBPF_VERSION" ]]; then
    echo "Installing libbpf $LIBBPF_VERSION (found: ${installed_libbpf:-none})."
    src="$(mktemp -d)"
    git clone --depth 1 -b "v$LIBBPF_VERSION" https://github.com/libbpf/libbpf.git "$src"
    make -C "$src/src"
    sudo make -C "$src/src" install PREFIX=/usr/local LIBDIR=/usr/local/lib
    sudo ldconfig
    # The install step runs as root and may leave root-owned files
    sudo rm -rf "$src"
else
    echo "libbpf $LIBBPF_VERSION is already installed."
fi

sudo chmod -R 777 "$WORK_DIR"

# Create an SSH key if this node has none
mkdir -p "$SSH_DIR"
chmod 700 "$SSH_DIR"
if [[ -z "$(find "$SSH_DIR" -maxdepth 1 -type f -name '*.pub' -print -quit)" ]]; then
    echo "No SSH public key found; generating an Ed25519 key."
    ssh-keygen -t ed25519 -C "$SSH_EMAIL" -f "$SSH_DIR/id_ed25519" -N ""
else
    echo "An SSH public key already exists; skipping key generation."
fi

# Let node0 log in to this node
touch "$SSH_DIR/authorized_keys"
chmod 600 "$SSH_DIR/authorized_keys"
if ! grep -qxF "$NODE0_PUBKEY" "$SSH_DIR/authorized_keys"; then
    # The leading newline protects a last line that has no line ending
    printf '\n%s\n' "$NODE0_PUBKEY" >> "$SSH_DIR/authorized_keys"
    echo "Authorized node0's SSH key."
fi
if [[ "$(hostname -s)" == "node0" ]] && ! grep -qsF "$NODE0_PUBKEY" "$SSH_DIR"/*.pub; then
    echo "WARNING: NODE0_PUBKEY in install.sh is outdated. Set it to this node's key:" >&2
    cat "$SSH_DIR"/*.pub >&2
fi

# Clone or update the repo
cd "$WORK_DIR"
if [[ -d "$REPO_NAME" ]]; then
    echo "Directory $REPO_NAME exists; pulling the latest changes."
    git -C "$REPO_NAME" pull
else
    echo "Directory $REPO_NAME does not exist; cloning it."
    if ! git clone "git@github.com:yindazhang/$REPO_NAME.git"; then
        echo "SSH clone failed, trying HTTPS..."
        git clone "https://github.com/yindazhang/$REPO_NAME.git"
    fi
fi

# This script may be older than the one in the repo that we have just pulled, for example if it was pasted. So install
# the packages that the new one lists too. If nothing is missing, this does nothing.
eval "$(sed -n '/^PACKAGES=(/,/^)/p' "$REPO_NAME/commands/install.sh")"
sudo apt-get install -y "${PACKAGES[@]}"
)
