#!/bin/bash
set -e

# QSSH Docker entrypoint
# Provisions local accounts and their home directories from
# /etc/qssh/authorized_keys, generates the host key if missing, then starts
# qsshd as root (it switches to the account for each session).

KEYS_FILE="/etc/qssh/authorized_keys"
HOST_KEY="/etc/qssh/host_key"

# Host key. qsshd key files start with the magic "QSSH". A file that does
# not (an empty or commented stub, or a key made by qssh-keygen) cannot be
# loaded: move it aside, never delete it, then generate a key. An existing
# qsshd key is kept: clients pin it. (Before 0.6.0 this test grepped for a
# line starting with "#", which can match inside a binary key and replaced
# a real key; `qsshd --generate-keys` no longer overwrites anything.)
if [ -f "$HOST_KEY" ] && [ "$(head -c 4 "$HOST_KEY")" != "QSSH" ]; then
    stub="$HOST_KEY.not-a-qsshd-key.$(date +%Y%m%d%H%M%S)"
    echo "$HOST_KEY is not a qsshd host key; moving it to $stub"
    mv "$HOST_KEY" "$stub"
fi
if [ ! -f "$HOST_KEY" ]; then
    echo "Generating host key..."
    /usr/local/bin/qsshd --generate-keys --host-key "$HOST_KEY"
fi

# Provision user home directories from authorized_keys
if [ -f "$KEYS_FILE" ]; then
    echo "Provisioning users from $KEYS_FILE..."
    while IFS= read -r line; do
        # Skip comments and empty lines
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ -z "${line// }" ]] && continue

        # Two authorized_keys formats supported:
        # 1. Standard: qssh-falcon512 <base64-key> user@host
        # 2. QSSH:    username qssh-falcon512 <base64-key>
        first_field=$(echo "$line" | awk '{print $1}')

        if [[ "$first_field" == qssh-* ]]; then
            # Standard format — extract username from comment (user@host)
            username=$(echo "$line" | awk '{print $NF}' | cut -d@ -f1)
        else
            # QSSH format — first field is username
            username="$first_field"
        fi

        # Skip if we couldn't extract a username
        if [ -z "$username" ] || [ "$username" = "*" ]; then
            continue
        fi

        # qsshd 0.6.0 accepts only local accounts with names made of
        # [A-Za-z0-9._-], not starting with "-" or ".". Skip anything else.
        if ! [[ "$username" =~ ^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$ ]]; then
            echo "Skipping invalid login name: $username"
            continue
        fi

        # The account must exist in the user database, or qsshd 0.6.0
        # refuses the login. /etc/passwd is not on a volume, so this runs on
        # every container start; the home directory under /home is kept.
        if ! id -u "$username" >/dev/null 2>&1; then
            echo "Creating account: $username"
            useradd -M -d "/home/$username" -s /bin/bash "$username"
        fi
        user_home=$(getent passwd "$username" | cut -d: -f6)
        # Only root and accounts living under /home are provisioned. The name
        # comes from a key comment, so a comment like "x@bin" must not touch
        # the image's system accounts (whose homes are /bin, /usr/sbin...).
        if [ "$username" != "root" ] && [ "$user_home" != "/home/$username" ]; then
            echo "Skipping system account: $username (home $user_home)"
            continue
        fi
        user_group=$(id -gn "$username")
        user_qssh="$user_home/.qssh"

        if [ ! -d "$user_qssh" ]; then
            echo "Creating home directory for user: $username"
            mkdir -p "$user_qssh"
        fi

        # Create per-user authorized_keys if it doesn't exist
        user_keys="$user_qssh/authorized_keys"
        if [ ! -f "$user_keys" ]; then
            echo "Provisioning authorized_keys for user: $username"
            # Keys for exactly this user: the name before "@" in the comment
            # (standard format) or the first field (QSSH format). Sessions
            # run as the account, so a substring match (before 0.6.0,
            # "bobby@host" also went to "bob") would let one user log in as
            # another.
            awk -v u="$username" '{
                if ($1 ~ /^qssh-/) { c = $NF; sub(/@.*/, "", c); if (c == u) print }
                else if ($1 == u) print
            }' "$KEYS_FILE" > "$user_keys"
        fi

        # Sessions run as the account, so its files must belong to it. The
        # uid can change when the container is recreated: fix it each start.
        if [ "$user_home" = "/home/$username" ]; then
            chown "$username:$user_group" "$user_home"
        fi
        chown -R "$username:$user_group" "$user_qssh"
        chmod 700 "$user_qssh"
        chmod 600 "$user_keys"

    done < "$KEYS_FILE"
    echo "User provisioning complete."
else
    echo "Warning: No authorized_keys file at $KEYS_FILE"
fi

# Ensure log directory exists
mkdir -p /var/log/qssh

# Exec qsshd with any passed arguments
exec /usr/local/bin/qsshd "$@"
