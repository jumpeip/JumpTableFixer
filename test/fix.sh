# usage: fix.sh <tag>...   runs the built extension on copies of analyzed projects (read-only), then surveys again
T=$(cd "$(dirname "$0")" && pwd); G=${GHIDRA_INSTALL_DIR:?set it to your Ghidra folder}; export GHIDRA_HEADLESS_MAXMEM=1200M
for t in "$@"; do
  R=$T/work/survey/$t; W=$(cygpath -w $R); E=$R/app/Roaming/ghidra/ghidra_12.2_PUBLIC/Extensions
  mkdir -p $E; rm -rf $E/JumpTableFixer; unzip -qo $T/../dist/*.zip -d $E; cp $T/scripts/*.java $R/scripts/; rm -f $R/after.tsv $R/fix.tsv
  ( export APPDATA="$W\\app\\Roaming" LOCALAPPDATA="$W\\app\\Local" TMP="$W\\tmp" TEMP="$W\\tmp"; cd $R
    timeout 280 "$G"/support/analyzeHeadless.bat "$W\\proj" $t -process -noanalysis -readOnly -scriptPath "$W\\scripts" -postScript JtFix.java "report:$W\\fix.tsv" -postScript JtSurvey.java "out:$W\\after.tsv" $POST > fix.log 2>&1 )
  grep -hE "JtFix.java> |JtSurvey.java> |Exception|error:" $R/fix.log | sed 's/(GhidraScript).*//' | head -6
done
