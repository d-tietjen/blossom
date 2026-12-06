#!/usr/bin/env bash
set -euo pipefail

# Run on Adam with a release-mode, post-quantum signatures benchmark binary.
# Each row is a fresh process: AWS-LC reads OPENSSL_ia32cap at process startup.
if (($# != 3)); then
  echo "usage: $0 BENCH_BINARY OUTPUT_DIR baseline|placement|parsed" >&2
  exit 2
fi
binary=$(realpath "$1")
out=$2
profile=$3
mkdir -p "$out"
out=$(realpath "$out")
test "$(hostname)" = adam
command -v taskset >/dev/null
test -x "$binary"
grep -q ' avx2 ' /proc/cpuinfo

# Ryzen 3950X: cores 0..15 are physical, 16..31 are their SMT siblings;
# four L3 groups each contain four physical cores. Assert the host mapping.
for item in '0 0' '1 0' '3 0' '4 1' '8 2' '12 3' '16 0' '20 1'; do
  read -r cpu expected <<<"$item"
  actual=$(cat "/sys/devices/system/cpu/cpu${cpu}/cache/index3/id")
  test "$actual" = "$expected"
done

sha256sum "$binary" >"$out/binary.sha256"
uname -srmo >"$out/host.txt"
lscpu -e=CPU,CORE,SOCKET,NODE,CACHE >>"$out/host.txt"
ldd "$binary" >"$out/linkage.txt" || true
printf 'profile\tverify\tkeys\tworkers\tplacement\tmask\ttrial\tnanos\n' >"$out/samples.tsv"

run_case() {
  local verify=$1 keys=$2 workers=$3 placement=$4 cpus=$5 mask=$6
  local name="${profile}.${verify}.k${keys}.w${workers}.${placement}.${mask}"
  local log="$out/$name.log"
  local -a env_args=(BLOSSOM_SIGNATURE_PLACEMENT=1
    BLOSSOM_PLACEMENT_KEYS="$keys" BLOSSOM_PLACEMENT_WORKERS="$workers"
    BLOSSOM_PLACEMENT_BATCH=769 BLOSSOM_PLACEMENT_REPETITIONS="${REPETITIONS:-5}"
    BLOSSOM_PLACEMENT_VERIFY="$verify")
  if [[ $mask == avx2_off ]]; then
    env_args+=(OPENSSL_ia32cap=:~0x20)
  fi
  echo "running $name cpus=$cpus" >&2
  env -u OPENSSL_ia32cap "${env_args[@]}" taskset -c "$cpus" "$binary" >"$log" 2>&1
  awk -v p="$profile" -v v="$verify" -v k="$keys" -v w="$workers" -v a="$placement" -v m="$mask" \
    '$1 == "sample" {print p "\t" v "\t" k "\t" w "\t" a "\t" m "\t" $2 "\t" $3}' "$log" >>"$out/samples.tsv"
}

case $profile in
  baseline)
    for keys in 1 8 12 32 128 769; do
      for mask in stock avx2_off; do
        run_case full "$keys" 1 one 0 "$mask"
      done
    done
    ;;
  placement)
    for keys in 1 32 769; do
      run_case full "$keys" 1 one 0 stock
      run_case full "$keys" 2 same_l3 0,1 stock
      run_case full "$keys" 2 spread_l3 0,4 stock
      run_case full "$keys" 4 same_l3 0,1,2,3 stock
      run_case full "$keys" 4 spread_l3 0,4,8,12 stock
      run_case full "$keys" 8 two_l3_physical 0,1,2,3,4,5,6,7 stock
      run_case full "$keys" 8 four_l3_physical 0,1,4,5,8,9,12,13 stock
      run_case full "$keys" 8 four_l3_smt 0,4,8,12,16,20,24,28 stock
    done
    ;;
  parsed)
    for keys in 1 8 12 32 128 769; do
      run_case full "$keys" 1 one 0 stock
      run_case parsed "$keys" 1 one 0 stock
    done
    ;;
  *) echo "unknown profile: $profile" >&2; exit 2 ;;
esac
