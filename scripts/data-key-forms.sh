#!/bin/bash
# LEGACY(ecies-data-key): how many agents on a chain still have a data key
# sealed with ECIES (a hybrid one starts with "0gHK"). Read-only. Ids are
# the identity registry's, so not every one is an agent of this contract.
#   scripts/data-key-forms.sh <rpc-url> <AgenticID address> <first id> <last id>
set -euo pipefail
export RPC=$1 ID=$2
FIRST=$3 LAST=$4
form() {
  if ! keys=$(cast call "$ID" 'sealedKeysOf(uint256)(bytes[])' "$1" --rpc-url "$RPC" 2>&1); then
    if grep -q revert <<<"$keys"; then echo "absent $1"; else echo "unread $1"; fi
    return
  fi
  all=$(grep -oE '0x[0-9a-f]+' <<<"$keys" | wc -l) hybrid=$(grep -oE '0x3067484b[0-9a-f]*' <<<"$keys" | wc -l)
  if [ "$all" -eq 0 ]; then echo "none $1"; elif [ "$all" -eq "$hybrid" ]; then echo "hybrid $1"; else echo "ecies $1"; fi
}
export -f form
seq "$FIRST" "$LAST" | xargs -P 8 -I{} bash -c 'form {}' | cut -d' ' -f1 | sort | uniq -c
