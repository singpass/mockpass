#!/bin/sh
set -eu

repo_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)

usage() {
	cat <<'USAGE'
Usage: ./mockpass.sh <command>

Commands:
  start --config <folder>  Build and start mockpass with its config in <folder> (created if missing)
  stop                     Stop mockpass
  logs [options]           Show mockpass logs, e.g. ./mockpass.sh logs --follow
  status                   Show whether mockpass is running
  help                     Show this help

Other settings are environment variables, e.g.
  MOCK_AUTO_LOGIN=S1234567D ./mockpass.sh start --config ~/my-app/mockpass
USAGE
}

fail() {
	printf 'mockpass.sh: %s\n' "$1" >&2
	exit "${2:-1}"
}

usage_error() {
	usage >&2
	fail "$1" 2
}

require_docker() {
	command -v docker >/dev/null 2>&1 || fail "docker not found. Install Docker Desktop or Colima."
	if ! docker info >/dev/null 2>&1; then
		if command -v colima >/dev/null 2>&1; then
			fail "Docker is not running. Start Docker first: colima start"
		fi
		fail "Docker is not running. Start Docker first: open Docker Desktop"
	fi
	docker compose version >/dev/null 2>&1 || fail "docker compose not found. Install the Docker Compose v2 plugin."
}

compose() {
	docker compose --project-name mockpass --file "$repo_dir/compose.yaml" "$@"
}

start() {
	config_dir=''
	while [ $# -gt 0 ]; do
		case $1 in
		--config)
			[ $# -ge 2 ] || usage_error "--config needs a folder"
			config_dir=$2
			shift 2
			;;
		--config=*)
			config_dir=${1#--config=}
			shift
			;;
		*) usage_error "unknown start option: $1" ;;
		esac
	done
	[ -n "$config_dir" ] || usage_error "start needs --config <folder>"

	require_docker
	mkdir -p -- "$config_dir"
	MOCK_CONFIG_DIR=$(CDPATH='' cd -- "$config_dir" && pwd -P)
	MOCK_UID=$(id -u)
	MOCK_GID=$(id -g)
	export MOCK_CONFIG_DIR MOCK_UID MOCK_GID
	compose up --detach --build
	printf 'mockpass is starting on http://%s:5156 with config from %s\n' "${MOCK_HOST:-127.0.0.1}" "$MOCK_CONFIG_DIR"
	printf 'Follow its logs with: %s logs --follow\n' "$0"
}

[ $# -gt 0 ] || usage_error "missing command"
command=$1
shift
case $command in
start) start "$@" ;;
stop)
	require_docker
	compose down
	;;
logs)
	require_docker
	compose logs "$@"
	;;
status)
	require_docker
	compose ps
	;;
help | -h | --help) usage ;;
*) usage_error "unknown command: $command" ;;
esac
