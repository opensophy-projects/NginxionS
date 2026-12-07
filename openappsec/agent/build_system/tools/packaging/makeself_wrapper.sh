# NginxionS: the packages of the agent are installed at every start, and the container of the agent runs as an
# unprivileged user (compose.yaml): the archives must not require root to unpack, so --needroot is dropped here.
export param="$2"
if [ "$param" = "--needroot" ]; then
    param=""
fi
export label="$5"
export version="$7"
export script="$8"
# the script may carry its own arguments after a semicolon ("./script;--x86"): they are the arguments of the script
# (makeself passes them to it), not of the shell, so they are kept apart here
script_args=""
arg=9
while [ $arg -le $# ]; do
    eval "a=\${$arg}"
    script_args="$script_args $a"
    arg=$((arg + 1))
done
case "$script" in
    *";"*)
        script_args="${script#*;} $script_args"
        script="${script%%;*}"
        ;;
esac
export script_args

# the arguments of the script, each one quoted for the command line of makeself
extra=""
if [ -n "$script_args" ]; then
    for a in $script_args; do
        extra="$extra \"$a\""
    done
fi
export extra

echo $6 | sed 's/ARGPACKINGMAGIC/\n/g' | awk -v cmd=$1 -v dir=$3 -v artifact=$4 '
{
  offset = index($0,"ARGSPACEMAGIC");
  space="";
  while(offset + length(space) < 40) space = space " ";
  gsub(/ARGSPACEMAGIC/,space,$0);
  if(length($0)) help = help "\\n" $0
}
END {
  gsub(/\\ /, " ", help);
  cmdline = cmd" -q";
  if (ENVIRON["param"] != "") cmdline = cmdline" "ENVIRON["param"];
  cmdline = cmdline" "dir" "artifact " \"" ENVIRON["label"] "\" \"" help "\" \"" ENVIRON["version"] "\" " ENVIRON["script"];
  if (ENVIRON["extra"] != "") cmdline = cmdline ENVIRON["extra"];
  system(cmdline);
}'
