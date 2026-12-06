#!/usr/bin/env bash
# Regression harness: analyzes each ROM of the corpus headlessly and dumps the result

set -euo pipefail

readonly REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
readonly WORK_DIR="$REPO_DIR/local/harness"
readonly MODULE_SETS_DIR="$WORK_DIR/modules"
readonly RESULTS_DIR="$WORK_DIR/out"
readonly SCRIPTS_DIR="$REPO_DIR/tools/ghidra_scripts"
readonly CORPUS_FILE="${CORPUS:-$REPO_DIR/local/corpus.tsv}"
readonly LOCAL_PROFILES_FILE="$REPO_DIR/local/profiles.tsv"
readonly SHARED_PROFILES_FILE="$REPO_DIR/tests/profiles.tsv"
readonly GHIDRA_DIR="${GHIDRA_INSTALL:-/opt/homebrew/opt/ghidra/libexec}"
readonly PARALLEL_JOBS="${JOBS:-3}"
readonly RESULT_FILES="funcs.txt disasm.txt decomp.c"

export JAVA_HOME="${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}"

usage() {
	cat <<-'USAGE'
		usage:
		  harness.sh snapshot <set> <extension-dir>...
		  harness.sh run <set> <profile> [rom] [nodecomp]
		  harness.sh summary <set>/<profile>
		  harness.sh diff <set>/<profile> <set>/<profile>
	USAGE
	exit 1
}

fail() {
	echo "harness: $*" >&2
	exit 1
}

ghidra_version() {
	sed -n 's/^application.version=//p' "$GHIDRA_DIR/Ghidra/application.properties"
}

summary_value() { # <summary file> <key>
	awk -v key="$2" '$1 == key { print $2 }' "$1"
}

# Prints "<language id> TAB <compiler spec id>" of the first profile row that matches
find_language() { # <profile> <fp> <mcu>
	local profile_files="$SHARED_PROFILES_FILE"
	[ -f "$LOCAL_PROFILES_FILE" ] && profile_files="$LOCAL_PROFILES_FILE $SHARED_PROFILES_FILE"
	# shellcheck disable=SC2086
	awk -F'\t' -v profile="$1" -v fp="$2" -v mcu="$3" '
		/^#/ { next }
		$1 == profile && ($2 == "*" || $2 == fp) && ($3 == "*" || $3 == mcu) {
			print $4 "\t" $5
			exit
		}' $profile_files
}

# Ghidra names its settings folder "ghidra" or "<user>-ghidra" depending on its location,
# so the module set goes into both.
install_module_set() { # <set> <settings root>
	local settings_name extensions_dir
	for settings_name in ghidra "${USER}-ghidra"; do
		extensions_dir="$2/$settings_name/ghidra_$(ghidra_version)_PUBLIC/Extensions"
		mkdir -p "$extensions_dir"
		rsync -a --delete "$MODULE_SETS_DIR/$1/" "$extensions_dir/"
	done
}

snapshot_module_set() { # <set> <extension-dir>...
	[ $# -ge 2 ] || usage
	local set_dir="$MODULE_SETS_DIR/$1" extension_dir
	shift
	rm -rf "$set_dir"
	mkdir -p "$set_dir"
	for extension_dir in "$@"; do
		[ -d "$extension_dir" ] || fail "not a directory: $extension_dir"
		# Ghidra rejects symlinked language files, so copy instead
		rsync -a --exclude '*.lock' --exclude 'build/' --exclude 'src/' --exclude '.git/' \
			"$extension_dir/" "$set_dir/$(basename "$extension_dir")/"
	done
	echo "module set '$(basename "$set_dir")': $(ls "$set_dir" | tr '\n' ' ')"
}

analyze_rom() { # <set> <profile> <rom name> <fp> <mcu> <rom path> <dump mode>
	local set="$1" profile="$2" rom="$3" fp="$4" mcu="$5" rom_path="$6" dump_mode="$7"
	local language_row language compiler result_dir project_dir settings_dir cache_dir

	language_row="$(find_language "$profile" "$fp" "$mcu")"
	if [ -z "$language_row" ]; then
		echo "SKIP $rom: profile '$profile' has no row for fp $fp / mcu $mcu"
		return 0
	fi
	language="${language_row%%	*}"
	compiler="${language_row##*	}"

	result_dir="$RESULTS_DIR/$set/$profile/$rom"
	project_dir="$WORK_DIR/proj/$set-$profile-$rom"
	cache_dir="$WORK_DIR/cache/$set-$profile-$rom"
	settings_dir="$WORK_DIR/xdg/$set"
	rm -rf "$result_dir" "$project_dir"
	mkdir -p "$result_dir" "$project_dir"
	install_module_set "$set" "$settings_dir"

	if [ ! -f "$rom_path" ]; then
		echo "FAIL $rom: ROM not found: $rom_path"
		return 1
	fi

	# shellcheck disable=SC2086
	XDG_CONFIG_HOME="$settings_dir" XDG_CACHE_HOME="$cache_dir" \
		"$GHIDRA_DIR/support/analyzeHeadless" "$project_dir" harness \
		-import "$rom_path" -loader BinaryLoader \
		-processor "$language" -cspec "$compiler" \
		-scriptPath "$SCRIPTS_DIR" -postScript HarnessDump.java "$result_dir" $dump_mode \
		-deleteProject > "$result_dir/ghidra.log" 2>&1 || true
	rm -rf "$project_dir" "$cache_dir"

	if [ ! -f "$result_dir/summary.txt" ]; then
		echo "FAIL $rom  $language  (see $result_dir/ghidra.log)"
		return 1
	fi
	echo "OK   $rom  $language  $(summary_value "$result_dir/summary.txt" functions) functions"
}

wait_for_jobs() { # <pid>...
	local pid failed=0
	for pid in "$@"; do
		wait "$pid" || failed=1
	done
	return $failed
}

run_corpus() { # <set> <profile> [rom] [nodecomp]
	[ $# -ge 2 ] || usage
	local set="$1" profile="$2" only_rom="${3:-}" dump_mode="${4:-}"
	if [ "$only_rom" = "nodecomp" ]; then
		dump_mode="nodecomp"
		only_rom=""
	fi
	[ -d "$MODULE_SETS_DIR/$set" ] || fail "no module set '$set' (create it with: snapshot)"
	[ -f "$CORPUS_FILE" ] || fail "no corpus file $CORPUS_FILE (see tests/corpus.example.tsv)"

	local rom fp mcu rom_path started=0 failed=0
	local job_pids=()
	while IFS=$'\t' read -r rom fp mcu rom_path; do
		case "$rom" in '' | \#*) continue ;; esac
		[ -z "$only_rom" ] || [ "$only_rom" = "$rom" ] || continue

		analyze_rom "$set" "$profile" "$rom" "$fp" "$mcu" "$rom_path" "$dump_mode" &
		job_pids+=("$!")
		started=$((started + 1))
		if [ "${#job_pids[@]}" -ge "$PARALLEL_JOBS" ]; then
			wait_for_jobs "${job_pids[@]}" || failed=1
			job_pids=()
		fi
	done < "$CORPUS_FILE"
	[ "${#job_pids[@]}" -eq 0 ] || wait_for_jobs "${job_pids[@]}" || failed=1

	[ "$started" -gt 0 ] || fail "no ROM matched"
	return $failed
}

print_summary() { # <set>/<profile>
	[ $# -eq 1 ] || usage
	local results="$RESULTS_DIR/$1" rom_dir
	[ -d "$results" ] || fail "no results in $results"

	local row_format='%-24s %9s %12s %12s %12s %9s %9s\n'
	# shellcheck disable=SC2059
	printf "$row_format" rom functions instructions orphan_bytes undefined errors dec_fail
	for rom_dir in "$results"/*/; do
		[ -f "$rom_dir/summary.txt" ] || continue
		awk -v rom="$(basename "$rom_dir")" -v row_format="$row_format" '
			{ value[$1] = $2 }
			END {
				printf row_format, rom, value["functions"], value["instructions"],
					value["orphan_code_bytes"], value["undefined_bytes"],
					value["error_bookmarks"], value["decompile_failures"]
			}' "$rom_dir/summary.txt"
	done
}

changed_line_count() { # <file a> <file b>
	if [ -f "$1" ] && [ -f "$2" ]; then
		diff "$1" "$2" | grep -c '^[<>]' || true
	else
		echo "-"
	fi
}

compare_results() { # <set>/<profile> <set>/<profile>
	[ $# -eq 2 ] || usage
	local before="$RESULTS_DIR/$1" after="$RESULTS_DIR/$2" rom_dir rom file
	[ -d "$before" ] || fail "no results in $before"
	[ -d "$after" ] || fail "no results in $after"

	printf '%-24s %12s %12s %12s   %s\n' rom $RESULT_FILES functions
	for rom_dir in "$before"/*/; do
		rom="$(basename "$rom_dir")"
		if [ ! -d "$after/$rom" ]; then
			printf '%-24s (no result in %s)\n' "$rom" "$2"
			continue
		fi
		printf '%-24s' "$rom"
		for file in $RESULT_FILES; do
			printf ' %12s' "$(changed_line_count "$before/$rom/$file" "$after/$rom/$file")"
		done
		printf '   %s -> %s\n' \
			"$(summary_value "$before/$rom/summary.txt" functions)" \
			"$(summary_value "$after/$rom/summary.txt" functions)"
	done
	echo "Columns count changed lines. Details: diff -u $before/<rom>/<file> $after/<rom>/<file>"
}

command="${1:-}"
[ $# -gt 0 ] && shift
case "$command" in
	snapshot) snapshot_module_set "$@" ;;
	run) run_corpus "$@" ;;
	summary) print_summary "$@" ;;
	diff) compare_results "$@" ;;
	*) usage ;;
esac
