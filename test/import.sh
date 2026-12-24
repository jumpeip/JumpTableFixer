# usage: import.sh <tag> <exe> <fixer true|false>   full auto-analysis with the extension installed
T=$(cd "$(dirname "$0")" && pwd); G=${GHIDRA_INSTALL_DIR:?set it to your Ghidra folder}; t=$1.$3; R=$T/work/import/$t; W=$(cygpath -w $R); rm -rf $R; E=$R/app/Roaming/ghidra/ghidra_12.2_PUBLIC/Extensions
mkdir -p $E $R/scripts $R/app/Local $R/tmp $R/proj; unzip -qo $T/../dist/*.zip -d $E; [ -n "$ALSO" ] && cp -r "$ALSO" $E/; cp $T/scripts/*.java $R/scripts/; X=$(cygpath -wa "$2"); [ -f "$2" ] || { echo "no file $2"; exit 1; }
export GHIDRA_HEADLESS_MAXMEM=1200M APPDATA="$W\\app\\Roaming" LOCALAPPDATA="$W\\app\\Local" TMP="$W\\tmp" TEMP="$W\\tmp"; cd $R; S=$SECONDS
timeout ${LIMIT:-150} "$G"/support/analyzeHeadless.bat "$W\\proj" p -import "$X" -scriptPath "$W\\scripts" -preScript JtOptions.java fixer:$3 -postScript JtSurvey.java "out:$W\\after.tsv" -postScript JtSwitches.java "out:$W\\sw.tsv" -postScript JtHealth.java "$W\\health.tsv" > run.log 2>&1
echo "[$t] $((SECONDS-S))s"; grep -hE "Jump Table Fixer: |JtSurvey.java> |JtHealth.java> |Exception|error:|Jump Table Fixer  " run.log | cut -c1-230 | head -8
