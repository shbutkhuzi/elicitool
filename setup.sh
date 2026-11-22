#!/bin/sh

if [ "${NEXMON_ROOT+x}" != x ]; then
    printf '%s\n' 'Navigate to Nexmon directory and setup environment first.' >&2
    exit 1
fi

destination_dir="$NEXMON_ROOT/patches/bcm43455c0/7_45_206/nexmon_rpi_206_patch"

usage() {
    printf 'Usage: %s copy\n       %s make [make arguments...]\n' "$0" "$0" >&2
    exit 2
}

case "${1:-}" in
    copy)
        [ "$#" -eq 1 ] || usage

        script_path=$(realpath -- "$0") || exit 1
        script_dir=$(dirname -- "$script_path")
        source_dir="$script_dir/nexmon_rpi_206_patch"

        if [ ! -d "$source_dir" ]; then
            printf 'Source directory does not exist: %s\n' "$source_dir" >&2
            exit 1
        fi

        mkdir -p -- "$destination_dir" || exit 1
        cp -av -- "$source_dir"/. "$destination_dir"/
        ;;
    make)
        shift
        exec make -C "$destination_dir" "$@"
        ;;
    *)
        usage
        ;;
esac
