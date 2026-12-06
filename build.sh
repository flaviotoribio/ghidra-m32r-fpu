#!/usr/bin/env bash
# Compiles the SLEIGH source and the Java classes of the module. With "install", also copies the
# module into the Ghidra user extensions folder.
set -euo pipefail

readonly REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
readonly LANGUAGES_DIR="$REPO_DIR/data/languages"
readonly JAVA_SOURCES_DIR="$REPO_DIR/src/main/java"
readonly CLASSES_DIR="$REPO_DIR/build/classes"
readonly MODULE_NAME="m32r-v2"
readonly JAR_FILE="$REPO_DIR/lib/$MODULE_NAME.jar"
readonly GHIDRA_DIR="${GHIDRA_INSTALL:-/opt/homebrew/opt/ghidra/libexec}"
readonly JDK_BIN_DIR="${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}/bin"

ghidra_version() {
	sed -n 's/^application.version=//p' "$GHIDRA_DIR/Ghidra/application.properties"
}

sleigh_classpath() {
	find "$GHIDRA_DIR/Ghidra/Framework/SoftwareModeling/lib" \
		"$GHIDRA_DIR/Ghidra/Framework/Generic/lib" \
		"$GHIDRA_DIR/Ghidra/Framework/Utility/lib" -name '*.jar' | tr '\n' ':'
}

ghidra_classpath() {
	find "$GHIDRA_DIR/Ghidra/Framework" "$GHIDRA_DIR/Ghidra/Features/Base" -name '*.jar' | tr '\n' ':'
}

# All optional checks on; the build fails on any SLEIGH warning.
compile_sleigh() {
	local output
	output="$("$JDK_BIN_DIR/java" -cp "$(sleigh_classpath)" ghidra.pcodeCPort.slgh_compile.SleighCompile \
		-u -l -t -e -f "$LANGUAGES_DIR/m32r.slaspec" 2>&1)" || {
		echo "$output" >&2
		return 1
	}
	if echo "$output" | grep -qi 'warning'; then
		echo "$output" >&2
		echo "build: SLEIGH warnings are not accepted" >&2
		return 1
	fi
	echo "compiled $LANGUAGES_DIR/m32r.sla"
}

# The build fails on any Java warning.
compile_java() {
	rm -rf "$CLASSES_DIR"
	mkdir -p "$CLASSES_DIR" "$(dirname "$JAR_FILE")"
	find "$JAVA_SOURCES_DIR" -name '*.java' -print0 |
		xargs -0 "$JDK_BIN_DIR/javac" -Xlint:all,-path -Werror -d "$CLASSES_DIR" -cp "$(ghidra_classpath)"
	"$JDK_BIN_DIR/jar" --create --file "$JAR_FILE" -C "$CLASSES_DIR" .
	echo "built $JAR_FILE"
}

# Ghidra rejects symlinked language files, so copy instead.
install_module() {
	local extensions_dir="$HOME/Library/ghidra/ghidra_$(ghidra_version)_PUBLIC/Extensions"
	[ -d "$extensions_dir" ] || extensions_dir="${GHIDRA_USER_EXTENSIONS:?set GHIDRA_USER_EXTENSIONS}"
	rsync -a --delete --exclude '.git/' --exclude 'local/' --exclude 'tools/' --exclude 'tests/' \
		--exclude 'docs/' --exclude 'src/' --exclude 'build/' --exclude '*.lock' \
		"$REPO_DIR/" "$extensions_dir/$MODULE_NAME/"
	echo "installed $extensions_dir/$MODULE_NAME (restart Ghidra to load it)"
}

compile_sleigh
compile_java
if [ "${1:-}" = "install" ]; then
	install_module
fi
