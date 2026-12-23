# usage: show.sh <tag> <address>...   on the survey copy of a program
T=$(cd "$(dirname "$0")" && pwd); G=${GHIDRA_INSTALL_DIR:?set it to your Ghidra folder}; t=$1; shift; R=$T/work/survey/$t; cp $T/scripts/*.java $R/scripts/; W=$(cygpath -w $R)
export GHIDRA_HEADLESS_MAXMEM=1G APPDATA="$W\\app\\Roaming" LOCALAPPDATA="$W\\app\\Local" TMP="$W\\tmp" TEMP="$W\\tmp"; cd $R
timeout 100 "$G"/support/analyzeHeadless.bat "$W\\proj" $t -process -noanalysis -readOnly -scriptPath "$W\\scripts" -postScript JtShow.java "$@" > show.log 2>&1; cat show.txt
