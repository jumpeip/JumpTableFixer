# usage: survey.sh <tag>...   surveys copies of the analyzed projects $SRC/<tag>.base/proj, one after another
T=$(cd "$(dirname "$0")" && pwd); G=${GHIDRA_INSTALL_DIR:?set it to your Ghidra folder}; R=$T/work/survey; SRC=${SRC:?folder with <tag>.base/proj, analyzed Ghidra projects}
export GHIDRA_HEADLESS_MAXMEM=1G
for t in "$@"; do
  mkdir -p $R/$t/scripts $R/$t/app/Roaming $R/$t/app/Local $R/$t/tmp
  cp -r $SRC/$t.base/proj $R/$t/; cp $T/scripts/*.java $R/$t/scripts/
  W=$(cygpath -w $R/$t)
  ( export APPDATA="$W\\app\\Roaming" LOCALAPPDATA="$W\\app\\Local" TMP="$W\\tmp" TEMP="$W\\tmp"
    cd $R/$t; timeout 170 "$G"/support/analyzeHeadless.bat "$W\\proj" $t -process -noanalysis -readOnly -scriptPath "$W\\scripts" -postScript JtSurvey.java "out:$W\\out.tsv" > run.log 2>&1 )
  head -1 $R/$t/out.tsv || tail -5 $R/$t/run.log
done
