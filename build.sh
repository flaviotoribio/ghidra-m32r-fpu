#!/usr/bin/env bash
# Compiles the SLEIGH source and the Java classes of the module. With "install", also copies the
# module into the Ghidra user extensions folder. With "package", also writes the extension archive
# that Ghidra installs with File > Install Extensions.
set -euo pipefail

readonly REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
readonly LANGUAGES_DIR="$REPO_DIR/data/languages"
readonly JAVA_SOURCES_DIR="$REPO_DIR/src/main/java"
readonly CLASSES_DIR="$REPO_DIR/build/classes"
readonly MODULE_NAME="m32r-fpu"
readonly JAR_FILE="$REPO_DIR/lib/$MODULE_NAME.jar"
readonly DIST_DIR="$REPO_DIR/dist"
readonly PROPERTIES_FILE="$REPO_DIR/extension.properties"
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

module_version() {
	sed -n 's/^moduleVersion=//p' "$PROPERTIES_FILE"
}

# Ghidra compares "version" with its own version when it installs an extension, so the copy
# carries the version of the Ghidra it was built with, and the date of the build. The description
# shows the module version, which Ghidra does not read.
write_stamped_properties() { # <file>
	sed -e "s/^version=.*/version=$(ghidra_version)/" \
		-e "s|^createdOn=.*|createdOn=$(date +%m/%d/%Y)|" \
		-e "/^description=/s/\$/. Version $(module_version)./" "$PROPERTIES_FILE" >"$1"
}

# Copies what Ghidra needs at run time. Ghidra rejects symlinked language files, so copy.
stage_module() { # <directory>
	rm -rf "$1"
	mkdir -p "$1/lib"
	rsync -a --exclude '*.lock' --exclude '*.log' --exclude '*.pdf' --exclude '.gitkeep' \
		"$REPO_DIR/Module.manifest" "$REPO_DIR/LICENSE" "$REPO_DIR/NOTICE" "$REPO_DIR/README.md" \
		"$REPO_DIR/data" "$REPO_DIR/docs" "$REPO_DIR/ghidra_scripts" "$1/"
	cp "$JAR_FILE" "$1/lib/"
	(cd "$JAVA_SOURCES_DIR" && zip -qrX "$1/lib/$MODULE_NAME-src.zip" . -x '.*')
	write_stamped_properties "$1/extension.properties"
}

install_module() {
	local extensions_dir="$HOME/Library/ghidra/ghidra_$(ghidra_version)_PUBLIC/Extensions"
	[ -d "$extensions_dir" ] || extensions_dir="${GHIDRA_USER_EXTENSIONS:?set GHIDRA_USER_EXTENSIONS}"
	stage_module "$extensions_dir/$MODULE_NAME"
	echo "installed $extensions_dir/$MODULE_NAME (restart Ghidra to load it)"
}

# The archive holds one folder with the module name, which is the layout Ghidra expects.
package_module() {
	local archive="$DIST_DIR/ghidra_$(ghidra_version)_PUBLIC_$MODULE_NAME-$(module_version).zip"
	[ -n "$(module_version)" ] || { echo "build: moduleVersion is missing in $PROPERTIES_FILE" >&2; return 1; }
	stage_module "$DIST_DIR/$MODULE_NAME"
	rm -f "$archive"
	(cd "$DIST_DIR" && zip -qrX "$archive" "$MODULE_NAME")
	rm -rf "$DIST_DIR/$MODULE_NAME"
	echo "packaged $archive"
}

compile_sleigh
compile_java
case "${1:-}" in
	install) install_module ;;
	package) package_module ;;
	"") ;;
	*) echo "usage: build.sh [install|package]" >&2; exit 2 ;;
esac
