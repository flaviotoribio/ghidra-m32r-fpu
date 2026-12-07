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
readonly INSTRUCTION_TESTS_FILE="$REPO_DIR/tests/instructions.tsv"
readonly TEST_RUN_NAME="instruction-tests"
readonly NO_FIXED_BASE="-"

export JAVA_HOME="${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}"

usage() {
	cat <<-'USAGE'
		usage:
		  harness.sh snapshot <set> <extension-dir>...
		  harness.sh run <set> <profile> [rom] [nodecomp]
		  harness.sh replay <reference set>/<profile> <set> <profile> [rom]
		  harness.sh test <set> <profile>
		  harness.sh assemble <set> <profile> [rom]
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
		extension_dir="$(cd "$extension_dir" && pwd)"
		# Ghidra rejects symlinked language files, so copy instead
		rsync -a --exclude '*.lock' --exclude '.git/' --exclude 'local/' --exclude 'build/' \
			--exclude 'src/' --exclude 'tools/' --exclude 'tests/' --exclude 'docs/' \
			"$extension_dir/" "$set_dir/$(basename "$extension_dir")/"
	done
	echo "module set '$(basename "$set_dir")': $(ls "$set_dir" | tr '\n' ' ')"
}

# Sets language, compiler, result_dir, project_dir, settings_dir and cache_dir for one ROM.
# Returns 1 when the profile has no language for it.
prepare_rom() { # <set> <profile> <rom name> <fp> <mcu> [results label, default: the profile]
	local results_label="${6:-$2}"
	local language_row
	language_row="$(find_language "$2" "$4" "$5")"
	if [ -z "$language_row" ]; then
		echo "SKIP $3: profile '$2' has no row for fp $4 / mcu $5"
		return 1
	fi
	language="${language_row%%	*}"
	compiler="${language_row##*	}"
	result_dir="$RESULTS_DIR/$1/$results_label/$3"
	project_dir="$WORK_DIR/proj/$1-$results_label-$3"
	cache_dir="$WORK_DIR/cache/$1-$results_label-$3"
	settings_dir="$WORK_DIR/xdg/$1"
	rm -rf "$result_dir" "$project_dir"
	mkdir -p "$result_dir" "$project_dir"
	install_module_set "$1" "$settings_dir"
}

# Imports the ROM into a throw-away project and runs the given post-script on it. With fixed
# bases, they are set before anything else; without, they are left to the analysis.
run_headless() { # <rom path> <fixed bases or ""> <analysis option or ""> <post-script> <argument>...
	local rom_path="$1" bases="$2" analysis_option="$3"
	local fixed_base_option=""
	[ -z "$bases" ] || fixed_base_option="-preScript SetFixedBase.java ${bases//,/ }"
	shift 3
	# shellcheck disable=SC2086
	XDG_CONFIG_HOME="$settings_dir" XDG_CACHE_HOME="$cache_dir" \
		"$GHIDRA_DIR/support/analyzeHeadless" "$project_dir" harness \
		-import "$rom_path" -loader BinaryLoader \
		-processor "$language" -cspec "$compiler" $analysis_option \
		-scriptPath "$SCRIPTS_DIR" $fixed_base_option -postScript "$@" \
		-deleteProject > "$result_dir/ghidra.log" 2>&1 || true
	rm -rf "$project_dir" "$cache_dir"
}

analyze_rom() { # <set> <profile> <rom name> <fp> <mcu> <rom path> <dump mode>
	local rom="$3" fp="$4" rom_path="$6" dump_mode="$7"
	local language compiler result_dir project_dir settings_dir cache_dir
	prepare_rom "$1" "$2" "$rom" "$fp" "$5" || return 0

	if [ ! -f "$rom_path" ]; then
		echo "FAIL $rom: ROM not found: $rom_path"
		return 1
	fi
	# shellcheck disable=SC2086
	run_headless "$rom_path" "" "" HarnessDump.java "$result_dir" $dump_mode

	if [ ! -f "$result_dir/summary.txt" ]; then
		echo "FAIL $rom  $language  (see $result_dir/ghidra.log)"
		return 1
	fi
	local found_bases
	found_bases="$(summary_value "$result_dir/summary.txt" fixed_bases)"
	if [ "$found_bases" != "$NO_FIXED_BASE" ] && [ "$found_bases" != "$fp" ]; then
		echo "FAIL $rom  $language  fixed bases $found_bases, the corpus says $fp"
		return 1
	fi
	echo "OK   $rom  $language  $(summary_value "$result_dir/summary.txt" functions) functions"
}

# Analyzes the ROM, then assembles the text of its instructions and compares the bytes.
assemble_rom() { # <set> <profile> <rom name> <fp> <mcu> <rom path>
	local rom="$3" rom_path="$6"
	local language compiler result_dir project_dir settings_dir cache_dir
	prepare_rom "$1" "$2" "$rom" "$4" "$5" "$2-assembler" || return 0

	local report="$result_dir/assembler.txt"
	run_headless "$rom_path" "" "" AssemblerRoundTrip.java "$report"

	if [ ! -s "$report" ]; then
		echo "FAIL $rom  $language  (see $result_dir/ghidra.log)"
		return 1
	fi
	echo "$rom  $(tail -1 "$report")"
	grep -v '^TOTAL' "$report" || true
}

# Decodes the instructions of a reference result with another language, without analysis.
replay_rom() { # <set> <profile> <rom name> <fp> <mcu> <rom path> <reference results>
	local rom="$3" fp="$4" rom_path="$6" reference_file="$7/$3/pcode.txt"
	local language compiler result_dir project_dir settings_dir cache_dir
	prepare_rom "$1" "$2" "$rom" "$fp" "$5" || return 0

	if [ ! -f "$reference_file" ]; then
		echo "FAIL $rom: no reference $reference_file"
		return 1
	fi
	run_headless "$rom_path" "$fp" "-noanalysis" ReplayInstructions.java "$reference_file" "$result_dir"

	if [ ! -s "$result_dir/pcode.txt" ]; then
		echo "FAIL $rom  $language  (see $result_dir/ghidra.log)"
		return 1
	fi
	echo "OK   $rom  $language  $(wc -l < "$result_dir/pcode.txt" | tr -d ' ') instructions replayed"
}

wait_for_jobs() { # <pid>...
	local pid failed=0
	for pid in "$@"; do
		wait "$pid" || failed=1
	done
	return $failed
}

# Runs the emulator tests with the language a profile gives for any ROM.
test_instructions() { # <set> <profile>
	[ $# -eq 2 ] || usage
	[ -d "$MODULE_SETS_DIR/$1" ] || fail "no module set '$1' (create it with: snapshot)"
	local language compiler result_dir project_dir settings_dir cache_dir
	prepare_rom "$1" "$2" "$TEST_RUN_NAME" "*" "*" || fail "profile '$2' has no row for any ROM"

	local blank_image="$WORK_DIR/blank.bin" report="$result_dir/report.txt"
	head -c 4096 /dev/zero > "$blank_image"
	run_headless "$blank_image" 0 "-noanalysis" InstructionTests.java "$INSTRUCTION_TESTS_FILE" "$report"

	[ -s "$report" ] || fail "the tests did not run (see $result_dir/ghidra.log)"
	grep '^FAIL' "$report" || true
	tail -1 "$report"
	! grep -q '^FAIL' "$report"
}

# Runs a job for every ROM of the corpus (or one ROM), a few in parallel.
for_each_rom() { # <only this rom or ""> <job> <set> <profile> <extra job argument>
	local only_rom="$1" job="$2" set="$3" profile="$4" extra="$5"
	[ -d "$MODULE_SETS_DIR/$set" ] || fail "no module set '$set' (create it with: snapshot)"
	[ -f "$CORPUS_FILE" ] || fail "no corpus file $CORPUS_FILE (see tests/corpus.example.tsv)"

	local rom fp mcu rom_path started=0 failed=0
	local job_pids=()
	while IFS=$'\t' read -r rom fp mcu rom_path; do
		case "$rom" in '' | \#*) continue ;; esac
		[ -z "$only_rom" ] || [ "$only_rom" = "$rom" ] || continue

		"$job" "$set" "$profile" "$rom" "$fp" "$mcu" "$rom_path" "$extra" &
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

run_corpus() { # <set> <profile> [rom] [nodecomp]
	[ $# -ge 2 ] || usage
	local only_rom="${3:-}" dump_mode="${4:-}"
	if [ "$only_rom" = "nodecomp" ]; then
		dump_mode="nodecomp"
		only_rom=""
	fi
	for_each_rom "$only_rom" analyze_rom "$1" "$2" "$dump_mode"
}

assemble_corpus() { # <set> <profile> [rom]
	[ $# -ge 2 ] || usage
	for_each_rom "${3:-}" assemble_rom "$1" "$2" ""
}

replay_corpus() { # <reference set>/<profile> <set> <profile> [rom]
	[ $# -ge 3 ] || usage
	local reference_results="$RESULTS_DIR/$1"
	[ -d "$reference_results" ] || fail "no results in $reference_results"
	for_each_rom "${4:-}" replay_rom "$2" "$3" "$reference_results"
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
		[ -f "$rom_dir/summary.txt" ] || continue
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
	replay) replay_corpus "$@" ;;
	test) test_instructions "$@" ;;
	assemble) assemble_corpus "$@" ;;
	summary) print_summary "$@" ;;
	diff) compare_results "$@" ;;
	*) usage ;;
esac
