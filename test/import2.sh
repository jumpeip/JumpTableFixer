# usage: import2.sh <tag> <exe> <true|false>   like import.sh, together with the installed FlirtAnalyzer and UndefinedTypeFixer
X="$APPDATA/ghidra/ghidra_12.2_PUBLIC/Extensions"; T=$(cd "$(dirname "$0")" && pwd); mkdir -p $T/work/also; cp -r "$X/FlirtAnalyzer" "$X/UndefinedTypeFixer" $T/work/also/ 2>/dev/null
cd $T; sed 's|^T=[^;]*;|T='$T';|; s|\[ -n "$ALSO" \] && cp -r "$ALSO" $E/|cp -r $T/work/also/* $E/|; s|t=$1.$3|t=$1.all.$3|' import.sh > work/import_all.sh; bash work/import_all.sh "$@"
