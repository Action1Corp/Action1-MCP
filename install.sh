#!/bin/sh
set -eu

python=
directory=
no_configure=false
while [ "$#" -gt 0 ]; do
    case "$1" in
        --python)
            [ "$#" -ge 2 ] && [ -n "$2" ] || { printf 'Missing Python executable\n' >&2; exit 1; }
            python=$2
            shift 2
            ;;
        --directory)
            [ "$#" -ge 2 ] && [ -n "$2" ] || { printf 'Missing source directory\n' >&2; exit 1; }
            directory=$2
            shift 2
            ;;
        --no-configure)
            no_configure=true
            shift
            ;;
        *)
            printf 'Usage: sh install.sh [--python python3.14] [--directory path] [--no-configure]\n' >&2
            exit 1
            ;;
    esac
done

root=
if [ -f "$0" ]; then root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd); fi
if [ -n "$directory" ] || [ ! -f "$root/scripts/install.py" ]; then
    directory=${directory:-"$HOME/.local/share/action1-mcp-source"}
    if [ -e "$directory" ] || [ -L "$directory" ]; then
        printf 'Source directory already exists: %s. Use its local installer or choose --directory.\n' "$directory" >&2
        exit 1
    fi
    stage=$(mktemp -d)
    trap 'rm -rf "$stage"' EXIT
    trap 'exit 1' HUP INT TERM
    curl -fsSL https://github.com/Action1Corp/Action1-MCP/archive/refs/heads/main.tar.gz -o "$stage/source.tar.gz"
    mkdir "$stage/source"
    tar -xzf "$stage/source.tar.gz" --strip-components=1 -C "$stage/source"
    [ -f "$stage/source/scripts/install.py" ] || { printf 'Archive has no shared installer\n' >&2; exit 1; }
    mkdir -p "$(dirname -- "$directory")"
    mkdir "$directory"
    cp -R "$stage/source/." "$directory"
    root=$(CDPATH= cd -- "$directory" && pwd)
    rm -rf "$stage"
    trap - EXIT HUP INT TERM
fi
set -- "$root/scripts/install.py"
if [ "$no_configure" = true ]; then set -- "$@" --no-configure; fi

if [ -n "$python" ]; then
    exec "$python" "$@"
fi

IFS= read -r version < "$root/.python-version"
exec uv run --no-project --python "$version" python "$@" --uv
