# shellcheck shell=sh
# Sourced by a script that defines die: puts .env's settings in its shell.
# A mounted .env is a pipe that blocks until its owner answers the read.
read_env() {
  cat .env & reader=$!
  { sleep 10; kill "$reader"; } >/dev/null 2>&1 & watchdog=$!
  wait "$reader" && kill "$watchdog"
}
if [ -e .env ]; then
  settings=$(read_env) || die ".env gave nothing in 10 seconds: allow its read where it is mounted from, then run this again"
  eval "$settings"
fi
