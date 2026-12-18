#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# Both containers use a private loopback. The authorization server keeps its tokens in memory.
image=ghcr.io/navikt/mock-oauth2-server:8.1.0@sha256:67da92438a93d4a79d5b7104c3bca6c150a12c21d8f5de154269bec741a2d531
tools=ubuntu:24.04
docker=${DOCKER_CLI:-docker}
jdk=${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}
out=${RESULTS_DIR:-"target/jmh-$(date -u +%Y%m%dT%H%M%SZ)"}
mkdir -p "$(dirname "$out")"
mkdir "$out"
out=$(realpath "$out")
echo "Saving results in $out"
mkdir "$out/lib"
test -x "$jdk/bin/javac"
"$docker" info --format '{{.OperatingSystem}} {{.KernelVersion}} {{.ServerVersion}}' > "$out/engine.txt"
git rev-parse HEAD > "$out/revision.txt"
"$jdk/bin/java" -version 2> "$out/java.txt"

sbt 'export benchmarks/Jmh/fullClasspathAsJars; export clientBenchmarks/Jmh/fullClasspathAsJars' > "$out/build.log" 2>&1 || { tail -20 "$out/build.log"; exit 1; }
python3 - "$out" <<'PY'
from pathlib import Path
import os, shutil, sys
out = Path(sys.argv[1])
lines = (out / "build.log").read_text().splitlines()
roots = {"OUT": Path("target/out"), "CSR_CACHE": Path(os.getenv("COURSIER_CACHE", Path.home()/".cache/coursier/v1")),
         "SBT_BOOT": Path.home()/".sbt/boot"}
# The client classpath comes second and holds every library of the first, so its version of a library wins.
chosen = {}
for listing in (s for s in lines if s.startswith("List(") and s.endswith(")")):
    for item in listing[5:-1].split(", "):
        cached = item.startswith("${CSR_CACHE}")
        for key, root in roots.items():
            item = item.replace("$" + "{" + key + "}", str(root))
        jar = Path(item.split(">sha256-",1)[0])
        chosen[str(jar.parent.parent) if cached else jar.name] = jar
for jar in chosen.values():
    dest = out / "lib" / jar.name
    if dest.exists() and dest.read_bytes() != jar.read_bytes():
        raise SystemExit(f"Conflicting jars named {jar.name}")
    shutil.copyfile(jar, dest)
PY
(cd "$out/lib" && sha256sum *.jar) > "$out/jars.sha256"
server=
worker=
cleanup() {
  if [[ -n "$worker" ]]; then "$docker" stop -t 2 "$worker" >/dev/null || true; fi
  if [[ -n "$server" ]]; then "$docker" stop -t 20 "$server" >/dev/null || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
server=$("$docker" run --rm -d --network none --cpuset-cpus "${SERVER_CPUS:-16-23}" \
  -e SERVER_HOSTNAME=127.0.0.1 -e SERVER_PORT=8080 -e LOG_LEVEL=WARN -e 'JSON_CONFIG={"interactiveLogin":false}' \
  "$image" | tr -d '\r')
worker=$("$docker" run --rm -d --network "container:$server" --cpuset-cpus "${JVM_CPUS:-0-15}" \
  --entrypoint /bin/sleep "$tools" infinity | tr -d '\r')
run() { "$docker" exec "$worker" "$@"; }
request() {
  run bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080 && printf "GET %s HTTP/1.0\r\nHost: 127.0.0.1:8080\r\n\r\n" "$1" >&3 && timeout 5 cat <&3' request "$1"
}
alive() { [[ $(run bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080 && printf "GET /isalive HTTP/1.0\r\n\r\n" >&3 && head -1 <&3' 2>/dev/null) == *" 200"* ]]; }
tar -C "$jdk" -cf - . | "$docker" cp - "$worker:/opt/"
tar -C "$out" -cf - lib | "$docker" cp - "$worker:/opt/"
for _ in $(seq 60); do
  alive && break
  sleep 1
done
alive
"$docker" image inspect --format '{{index .RepoDigests 0}} {{.Created}}' "$image" > "$out/server.txt"
request /default/.well-known/openid-configuration > "$out/discovery.txt" || true
run sh -c 'grep Cpus_allowed_list /proc/self/status; cat /proc/net/dev' > "$out/network.txt"
test "$("$docker" inspect --format '{{.HostConfig.NetworkMode}}' "$server" | tr -d '\r')" = none
flags=(-t 1 -f 3 -foe true -jvmArgs '-Xms1g -Xmx1g -XX:+UseG1GC -XX:ActiveProcessorCount=16')
short=(-wi 3 -w 1s -i 5 -r 1s)
long=(-wi 5 -w 2s -i 5 -r 2s)
if [[ ${SMOKE:-0} == 1 ]]; then
  flags=(-t 1 -f 1 -foe true)
  short=(-wi 1 -w 500ms -i 1 -r 500ms)
fi
measure() {
  local name=$1 pattern=$2
  shift 2
  echo "$(date -u +%FT%TZ) $name"
  run /opt/bin/java -cp '/opt/lib/*' org.openjdk.jmh.Main "${flags[@]}" "$@" -rf json -rff "/tmp/$name.json" "$pattern" \
    > "$out/$name.log" 2>&1 || { tail -40 "$out/$name.log"; exit 1; }
  run cat "/tmp/$name.json" > "$out/$name.json"
  python3 -c 'import json,sys; rows=json.load(open(sys.argv[1])); assert rows; print(len(rows), "results")' "$out/$name.json"
}
if [[ ${SMOKE:-0} == 1 ]]; then
  measure smoke "${ONLY:-VerifyBenchmark[.]|KeySetBenchmark[.]|CodecBenchmark[.]|DocumentBenchmark[.]|ClientBenchmark[.]}" "${short[@]}" -prof gc
  exit
fi
for suite in ${SUITES:-Verify KeySet Codec Document Client}; do
  timing=("${short[@]}")
  if [[ $suite == Client ]]; then timing=("${long[@]}"); fi
  measure "$suite" "^oauth4s[.]benchmarks[.]${suite}Benchmark[.]" "${timing[@]}" -prof gc
done
