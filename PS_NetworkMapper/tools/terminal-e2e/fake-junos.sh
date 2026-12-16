#!/bin/bash
# A tiny Junos-like CLI for the terminal end-to-end tests: the sshd fixture runs it as the login
# shell (ForceCommand), on a real PTY. "user@sw1>" in operational mode, "user@sw1#" plus "[edit]"
# in configuration mode. Test-only; never shipped.
user="$(id -un)"
host="sw1"
mode="op"
print_prompt() {
    if [ "$mode" = "cfg" ]; then printf '\n[edit]\n%s@%s# ' "$user" "$host"; else printf '%s@%s> ' "$user" "$host"; fi
}
printf '\n--- JUNOS 23.4R2.13 Kernel 64-bit (fake, for tests)\n'
print_prompt
while IFS= read -r line; do
    line="${line%$'\r'}"
    case "$line" in
        "") ;;
        "stty size") stty size ;;
        "configure"|"edit") mode="cfg"; printf 'Entering configuration mode\n' ;;
        "exit"|"quit")
            if [ "$mode" = "cfg" ]; then mode="op"; printf 'Exiting configuration mode\n'; else exit 0; fi ;;
        "show interfaces terse")
            printf 'Interface               Admin Link Proto    Local                 Remote\n'
            for i in $(seq 0 47); do printf 'ge-0/0/%-15s up    up\n' "$i"; done ;;
        "show lldp neighbors")
            printf 'Local Interface    Parent Interface    Chassis Id          Port info          System Name\n'
            printf 'xe-0/1/0           -                   aa:bb:cc:00:00:01   xe-0/1/0           sw2\n' ;;
        "show version") printf 'Hostname: %s\nModel: ex4300-48p\nJunos: 23.4R2.13\n' "$host" ;;
        "flood") for i in $(seq 1 20000); do printf 'line %05d the quick brown fox jumps over the lazy dog\n' "$i"; done ;;
        "unicode") printf 'caf\xc3\xa9 \xe2\x9c\x93 \xe6\x97\xa5\xe6\x9c\xac\n' ;;
        delay\ [0-9]) sleep "${line#delay }"; printf 'done after a delay\n' ;;
        "link") printf 'See https://www.juniper.net/documentation/ for details\n' ;;
        *) printf '%s\n' "                     ^" "unknown command." ;;
    esac
    print_prompt
done
