#!/usr/bin/env bash
set -euo pipefail

banka=$(realpath "$1")
shift
work=$(mktemp -d)
scripts=$(dirname "$(realpath "$0")")
python=python3
windows=
if [ "${OS:-}" = Windows_NT ]; then
    windows=1
    python=python
    banka=$(cygpath -m "$banka")
    work=$(cygpath -lm "$work")
    scripts=$(cygpath -m "$scripts")
    export USERPROFILE=$work/home
    # Paths in arguments are often those of the guest.
    export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' PYTHONUTF8=1
fi
project="$work/Ein Projékt"
export BANKA_HOME=${BANKA_HOME:-$work/banka}
export HOME=$work/home
failed=()

cleanup() {
    "$banka" stop --all >/dev/null 2>&1 || true
    # On Windows a process that is about to end keeps its directory from being removed. None may stay.
    for _ in $(seq 100); do rm -rf "$work" 2>/dev/null && return; sleep 0.1; done
    rm -rf "$work"
}
trap cleanup EXIT

fail() {
    echo "      $*" >&2
    return 1
}
expect() { # EXPECTED ACTUAL
    [ "$1" = "$2" ] || fail "expected: $1"$'\n'"      got:      $2"
}
contains() { # PART TEXT
    case $2 in *"$1"*) ;; *) fail "expected to find: $1"$'\n'"      in: $2" ;; esac
}
# Not `grep -q`: that stops reading when it has found something, and the writer fails.
lacks() { # PART TEXT
    case $2 in *"$1"*) fail "did not expect to find: $1"$'\n'"      in: $2" ;; esac
}
b() { "$banka" "$@"; }
in_box() { b exec box -- "$@"; }
# The command has to run in the sandbox and to fail there. No answer at all does not count.
refused() { # SANDBOX COMMAND MESSAGE
    local out
    out=$(b exec "$1" -- sh -c "($2) >/dev/null 2>&1; echo \"status \$?\"" 2>/dev/null) || true
    case $out in
        "status 0") fail "$3" ;;
        "status "*) ;;
        *) fail "the sandbox did not answer: $2" ;;
    esac
}
terminal() { "$python" "$scripts/terminal.py" "$@"; }
in_guest() {
    if [ $windows ]; then sed -E 's|^(.):|/\L\1|' <<<"$1"; else echo "$1"; fi
}
pid_of_supervisor() { b ls --json | sed -n 's/.*"pid": \([0-9]*\).*/\1/p'; }
kill_hard() {
    if [ $windows ]; then taskkill /F /PID "$1" >/dev/null; else kill -9 "$1"; fi
}
suspend() {
    if [ $windows ]; then
        powershell -NoProfile -Command "
            \$t = Add-Type -PassThru -Name N -Namespace N -MemberDefinition '[DllImport(\"ntdll\")]
                public static extern int NtSuspendProcess(IntPtr h);'
            exit \$t::NtSuspendProcess((Get-Process -Id $1).Handle)"
    else
        kill -STOP "$1"
    fi
}

prepare() {
    mkdir -p "$HOME/.claude" "$HOME/.codex" "$project/vault" "$project/src"
    cd "$project"
    git init -q .
    git config --global user.name "Test \"T\" User"
    git config --global user.email t@example.com
    git config --global core.autocrlf true
    printf 'one\r\ntwo\r\n' >lines.txt
    git add lines.txt
    git commit -q --allow-empty -m init
    echo KEY=topsecret >.env
    echo KEY= >.env.example
    echo gold >vault/gold
    echo vault/ >.bankaignore
    echo 'fn main() {}' >src/main.rs
    local expires=$((($(date +%s) + 86400) * 1000))
    cat >"$HOME/.claude/.credentials.json" <<EOF
{"claudeAiOauth": {"accessToken": "sk-ant-oat01-REALACCESS", "refreshToken": "sk-ant-ort01-REALREFRESH",
 "expiresAt": $expires, "scopes": ["user:inference", "user:profile"], "subscriptionType": "max",
 "rateLimitTier": "default_claude_max_20x"}}
EOF
    chmod 600 "$HOME/.claude/.credentials.json"
    echo '{"oauthAccount": {"emailAddress": "test@example.com", "organizationName": "Test"}}' >"$HOME/.claude.json"
    printf 'the-real-value' | b secret set echo --env ECHO_KEY --host postman-echo.com
}

test_create() {
    time b create shell --name box --cpus 2 --memory 2G --secret echo --credentials claude
    time in_box true
}

test_identity() {
    expect "agent /home/agent $(in_guest "$project")" "$(in_box sh -c 'echo $(whoami) $HOME $PWD')"
    expect root "$(in_box sudo whoami)"
    expect root "$(b exec -u root box -- whoami)"
    expect 127 "$(in_box no-such-program 2>/dev/null || echo $?)"
    expect 7 "$(in_box sh -c 'exit 7' || echo $?)"
    expect "out" "$(in_box sh -c 'echo out; echo err >&2' 2>/dev/null)"
    expect "piped" "$(echo piped | in_box cat)"
    expect 10000000 "$(in_box head -c 10000000 /dev/zero | wc -c)"
    expect 10000000 "$(head -c 10000000 /dev/zero | in_box wc -c)"
}

test_visibility() {
    lacks "/.env/" "$(in_box ls -A | tr '\n' / | sed 's|^|/|')"
    refused box 'cat .env' ".env is readable"
    refused box 'sudo cat .env' ".env is readable for root"
    refused box 'ls vault' "vault is visible"
    refused box 'cat vault/gold' "a file in vault is readable"
    refused box 'echo x > .env' ".env can be overwritten"
    refused box 'mv src/main.rs .env' ".env can be replaced"
    refused box 'echo "[core]" >> .git/config' ".git/config is writable"
    refused box 'echo x > .git/hooks/pre-commit' "hooks are writable"
    refused box 'sudo sh -c "echo x > .git/hooks/pre-commit"' "hooks are writable for root"
    refused box 'echo ../evil > .git/commondir' "the repository can be redirected"
    refused box 'mkdir -p nested && cd nested && git init -q' "a repository can be created"
    # Without a valid .git, git would take the directory itself for a repository and obey `config`.
    refused box 'echo "ref: refs/heads/main" > HEAD' "a bare repository can be faked"
    refused box 'mkdir -p .git/x && cp .git/HEAD .git/x/ && mv .git/x src/' \
        "a bare repository can be moved out of .git"
    in_box sh -c 'git switch -q -c other && git switch -q - && git branch -q -d other'
    refused box 'mkdir -p nested && echo "gitdir: x" > nested/.git' "a repository can be faked"
    refused box 'rm -f .bankaignore' ".bankaignore can be removed"
    echo secret >"$work/outside"
    refused box 'cat ../outside' "a file next to the project is readable"
    in_box sh -c 'ln -s ../outside link'
    refused box 'cat link' "a link leads out of the project"
    in_box rm link
    expect secret "$(cat "$work/outside")"
    expect KEY=topsecret "$(cat .env)"
    expect gold "$(cat vault/gold)"
    expect KEY= "$(in_box cat .env.example)"
    in_box sh -c 'echo new > src/new.txt && mkdir -p a/b && mv src/new.txt a/b/'
    expect new "$(cat a/b/new.txt)"
    [ $windows ] || expect "$(id -u)" "$(stat -c %u a/b/new.txt)"
    expect "" "$(in_box git status --porcelain lines.txt)"
    in_box sh -c 'git add src && git commit -qm work'
    expect 'Test "T" User <t@example.com> work' "$(git log -1 --format='%an <%ae> %s')"
}

test_live_rules() {
    echo data >late.txt
    expect data "$(in_box cat late.txt)"
    b files box --hide late.txt >/dev/null
    sleep 1.5
    refused box "cat late.txt" "late.txt is still visible"
    b files box --show late.txt >/dev/null
    sleep 1.5
    expect data "$(in_box cat late.txt)"
    echo late.txt >>.bankaignore
    sleep 4
    refused box "cat late.txt" ".bankaignore was not reloaded"
    contains late.txt "$(b files box)"
    echo old >fixed.txt
    b files box --read-only fixed.txt >/dev/null
    sleep 1.5
    expect old "$(in_box cat fixed.txt)"
    refused box "echo new >fixed.txt" "fixed.txt can be changed"
    refused box "rm -f fixed.txt" "fixed.txt can be removed"
    expect old "$(cat fixed.txt)"
}

test_network() {
    contains balanced "$(b network box)"
    contains "Example Domain" "$(in_box curl -sSm 20 https://example.com)"
    in_box curl -sSm 20 -o /dev/null https://registry.npmjs.org/react
    refused box "curl -sm 10 https://www.iana.org" "a host that is not on the list is reachable"
    refused box "curl -skm 10 https://1.1.1.1" "an address that is not on the list is reachable"
    b network box allow www.iana.org >/dev/null
    in_box curl -sSm 20 -o /dev/null https://www.iana.org
    b network box remove www.iana.org >/dev/null
    b network box preset open >/dev/null
    in_box curl -sSm 20 -o /dev/null https://www.iana.org
    b network box preset balanced >/dev/null
    lacks banka "$(in_box curl -svm 20 https://example.com 2>&1 | grep -i issuer:)"
    refused box "curl -sfm 5 http://169.254.169.254/" "the metadata service is reachable"
    b network box deny example.com >/dev/null
    refused box "curl -sm 10 https://example.com" "denied host is reachable"
    contains example.com "$(b network box log --denied)"
    b network box remove example.com >/dev/null
    b network box preset locked >/dev/null
    refused box "curl -sm 10 https://example.com" "reachable although locked"
    b network box preset balanced >/dev/null
    in_box curl -sSm 20 -o /dev/null https://example.com
}

test_secrets() {
    lacks the-real-value "$(in_box env)"
    local echoed
    echoed=$(in_box sh -c 'curl -sSm 20 -H "Authorization: Bearer $ECHO_KEY" https://postman-echo.com/headers')
    contains "Bearer the-real-value" "$echoed"
}

test_claude_login() {
    local file
    file=$(in_box sh -c 'cat ~/.claude/.credentials.json ~/.claude.json')
    contains '"max"' "$file"
    contains test@example.com "$file"
    lacks REAL "$file"
    # The service knows neither token, so it has to complain about the real one, not about a
    # malformed request.
    local reply
    reply=$(in_box sh -c 't=$(jq -r .claudeAiOauth.accessToken ~/.claude/.credentials.json)
        curl -sSm 20 https://api.anthropic.com/api/oauth/profile -H "Authorization: Bearer $t"')
    contains authentication_error "$reply"
}

test_ports() {
    in_box sh -c 'cd /tmp && echo served > page && exec python3 -m http.server 8000 >/dev/null 2>&1' &
    local port
    port=$(b ports box --publish 0:8000 | sed 's/.*:\([0-9]*\) ->.*/\1/')
    for _ in $(seq 50); do curl -sf "http://127.0.0.1:$port/page" >/dev/null && break || sleep 0.1; done
    expect served "$(curl -s "http://127.0.0.1:$port/page")"
    b ports box --unpublish 8000
    curl -s "http://127.0.0.1:$port/page" && fail "still published"
    kill %1 || true
    wait || true
}

test_copy() {
    echo hello >"$work/file"
    b cp "$work/file" box:/tmp/
    expect hello "$(in_box cat /tmp/file)"
    in_box sh -c 'mkdir -p ~/out/deep && echo x > ~/out/deep/x'
    b cp box:~/out "$work/out"
    expect x "$(cat "$work/out/deep/x")"
    in_box sh -c 'mkfifo ~/out/pipe'
    contains pipe "$(b cp box:~/out "$work/out2" 2>&1)"
    expect x "$(cat "$work/out2/deep/x")"
    mkdir -p "$work/elsewhere"
    if in_box ln -s "$(in_guest "$work")/elsewhere" planted; then
        b cp box:/etc/hostname planted 2>/dev/null && [ -L planted ] && fail "a copy has followed a link of the sandbox"
        expect "" "$(ls "$work/elsewhere")"
        rm -f planted
    fi
    b cp box:/nowhere "$work/out3" 2>/dev/null && fail "copied something that does not exist"
    test ! -e "$work/out3"
}

test_terminal() {
    local out
    out=$(terminal --timeout 20 expect:ready size:100x30 'send:next\r' expect:asleep 'send:\x03' -- \
        "$banka" exec box -- bash -c 'tty; echo "colors: $COLORTERM"; stty size; echo ready; read -r x
            # The console of Windows says nothing for half a second after such a change.
            for _ in $(seq 50); do [ "$(stty size)" = "40 120" ] || break; sleep 0.1; done
            echo "$x: $(stty size)"
            trap "echo interrupted" INT; echo asleep; sleep 60; echo end') || fail "$out"
    contains /dev/pts/ "$out"
    contains "40 120" "$out"
    contains "next: 30 100" "$out"
    contains interrupted "$out"
    out=$(terminal --timeout 30 -- "$banka" run shell --name box -- sh -c 'curl -sm 10 https://www.iana.org; true')
    contains "has blocked: www.iana.org" "$out"
    contains "banka network box allow" "$out"
    [ ! $windows ] || contains "colors: truecolor" "$out"
}

test_persistence() {
    in_box sh -c 'echo kept > ~/kept; sync'
    time b stop box
    in_box true
    expect kept "$(in_box cat /home/agent/kept)"
    contains '"running": true' "$(b ls --json)"
    kill_hard "$(pid_of_supervisor)"
    sleep 0.2
    expect kept "$(in_box cat /home/agent/kept)"
    suspend "$(pid_of_supervisor)"
    contains killed "$(b stop box 2>&1)"
    expect kept "$(in_box cat /home/agent/kept)"
}

test_chats() {
    b create claude --name chat --memory 1G 2>/dev/null
    b exec chat -- sh -c 'echo remember >~/.claude/projects/x; echo gone >~/other; stat -c "%U %a" ~/.claude/projects' \
        >"$work/out-chats"
    expect "agent 700" "$(cat "$work/out-chats")"
    b stop chat
    expect remember "$(b exec chat -- sh -c 'cat ~/.claude/projects/x')"
    b rm -f chat 2>/dev/null
    contains kept "$(b chats)"
    mkdir -p "$work/elsewhere"
    b create claude "$work/elsewhere" --name chat --memory 1G 2>/dev/null
    b exec chat -- sh -c 'test ! -e ~/.claude/projects/x'
    b rm -f --chats chat 2>/dev/null
    b create claude --name chat --memory 1G 2>/dev/null
    expect "remember no" "$(b exec chat -- sh -c 'cat ~/.claude/projects/x; test -e ~/other && echo yes || echo no' | xargs)"
    b chats rm -f chat 2>/dev/null && fail "deleted the chats of a sandbox that exists"
    b rm -f --chats chat
    lacks chat "$(b chats 2>/dev/null)"
}

test_options() {
    local options="$work/options"
    mkdir -p "$options/ci" "$options/docs"
    cd "$options"
    git init -q .
    echo SECRET >.env
    echo x | tee ci/run.sh docs/a.md x.db main.rs >/dev/null
    [ -e "$BANKA_HOME/config/config.toml" ] && mv "$BANKA_HOME/config/config.toml" "$work/config.toml"
    mkdir -p "$BANKA_HOME/config"
    { cat "$work/config.toml" 2>/dev/null || true; printf 'hide = ["*.db"]\nmemory = "1G"\nnetwork = "locked"\n[env]\nMINE = "1"\n'; } \
        >"$BANKA_HOME/config/config.toml"
    printf 'hide = ["docs", "!.env"]\nnetwork = "open"\nallow = ["example.com"]\n[env]\nTHEIRS = "2"\n' >banka.toml
    b create shell --name opt --read-only ci --no-credentials -e PASSED=3
    expect "1 2 3" "$(b exec opt -- sh -c 'echo $MINE $THEIRS $PASSED')"
    expect "banka.toml ci main.rs" "$(b exec opt -- ls | xargs)"
    refused opt 'cat .env' "the project has revealed .env"
    refused opt 'cat x.db' "a file hidden in the configuration is visible"
    refused opt 'echo y > ci/run.sh' "a read-only file is writable"
    refused opt 'mv ci old' "a read-only directory can be moved"
    refused opt 'echo > banka.toml' "banka.toml is writable"
    refused opt 'curl -sm 10 https://example.com' "the project has opened the network"
    refused opt 'test -n "$ECHO_KEY" || grep -r banka ~/.claude' "there are credentials"
    contains "locked" "$(b network opt)"
    echo 'allow = ["www.iana.org"]' >banka.toml
    contains "asks for access to www.iana.org" "$(b create shell --name ask --network balanced 2>&1)"
    b rm -f ask >/dev/null
    b stop opt
    b create shell --name opt --show x.db --unprotected-git
    expect x "$(b exec opt -- cat x.db)"
    b exec opt -- git config user.name changed
    expect changed "$(git config user.name)"
    refused opt 'echo y > ci/run.sh' "an earlier option was forgotten"
    b rm -f opt >/dev/null
    rm "$BANKA_HOME/config/config.toml"
    [ ! -e "$work/config.toml" ] || mv "$work/config.toml" "$BANKA_HOME/config/config.toml"
}

test_isolation() {
    mkdir -p "$work/extra" node_modules
    echo e >"$work/extra/e"
    echo host >node_modules/host
    b create shell . "$work/extra:/extra:ro" --name box2 --memory 1G --private node_modules --only src --only node_modules
    expect e "$(b exec box2 -- cat /extra/e)"
    refused box2 'echo x > /extra/e' "read-only share is writable"
    refused box2 'sudo sh -c "echo x > /extra/e"' "read-only share is writable for root"
    b exec box2 -- sh -c 'test ! -e node_modules/host && echo guest > node_modules/guest'
    test ! -e node_modules/guest || fail "private directory is shared"
    expect "node_modules src" "$(b exec box2 -- ls -A | xargs)"
    expect src "$(b exec box2 -- sh -c 'ls -d */src src' 2>/dev/null | xargs)"
    b rm -f box2 >/dev/null
    test -e node_modules/host
}

test_shares() {
    mkdir -p "$work/lib"
    echo s >"$work/lib/.env"
    echo l >"$work/lib/lib.txt"
    echo single >"$work/single.txt"
    git worktree add -q "$work/tree" -b tree
    b create shell "$work/tree" "$work/lib" "$work/single.txt" --name tree --memory 1G --hide '*.txt' --show single.txt
    expect "" "$(b exec tree -- ls -A "$(in_guest "$work/lib")")"
    expect single "$(b exec tree -- cat "$(in_guest "$work/single.txt")")"
    contains "On branch tree" "$(b exec tree -- git status)"
    refused tree 'echo x >> "$(git rev-parse --git-common-dir)/config"' "the repository's config is writable"
    b create shell "$work/lib" "$work" --name nested 2>/dev/null && fail "nested directories are accepted"
    b exec tree -- sh -c 'echo mine > ~/mine'
    b stop tree
    git worktree remove --force "$work/tree"
    expect mine "$(b exec tree -- cat /home/agent/mine 2>/dev/null)"
    b rm -f tree >/dev/null
}

test_setup() {
    mkdir -p "$work/prepared"
    cd "$work/prepared"
    echo 'setup = "echo once >> ~/log; false"' >banka.toml
    b run shell --name prep -- true 2>/dev/null </dev/null && fail "the script's failure was ignored"
    expect once "$(b exec prep -- sh -c 'cat ~/log' 2>/dev/null)"
    echo 'setup = "echo twice >> ~/log"' >banka.toml
    b start prep
    b start prep
    expect "once twice" "$(b exec prep -- sh -c 'cat ~/log' | xargs)"
    b rm -f prep >/dev/null
}

test_idle() {
    mkdir -p "$work/lib"
    b create shell "$work/lib" --name idle --memory 1G --idle-timeout 3
    b exec -d idle -- sleep 8
    sleep 6
    contains '"running": true' "$(b ls --json | sed -n '/"name": "idle"/,/"running"/p')"
    sleep 9
    contains '"running": false' "$(b ls --json | sed -n '/"name": "idle"/,/"running"/p')"
    b rm -f idle >/dev/null
}

test_images() {
    b create shell "$work/lib" --name alp --memory 1G --image public.ecr.aws/docker/library/alpine:3
    contains Alpine "$(b exec alp -- cat /etc/os-release)"
    expect "1000 l" "$(b exec alp -- sh -c 'echo $(id -u) $(cat lib.txt)')"
    b exec alp -- sh -c 'echo x > written.txt'
    expect x "$(cat "$work/lib/written.txt")"
    b rm -f alp >/dev/null
    b create shell "$work/lib" --name nod --memory 2G --docker --image public.ecr.aws/docker/library/node:22
    contains v22 "$(b exec nod -- node --version)"
    contains "Server Version" "$(b exec nod -- sh -c 'for i in $(seq 50); do
        docker info >/dev/null 2>&1 && break; sleep 0.2; done; docker info')"
    b rm -f nod >/dev/null
}

test_claude() {
    time b create claude --name cc --memory 2G
    contains "Claude Code" "$(b exec cc -- claude --version)"
    local status
    status=$(b exec cc -- claude auth status || true)
    echo "$status"
    contains claude.ai "$status"
    contains max "$status"
    local reply
    reply=$(b exec cc -- timeout 60 claude -p hi 2>&1 </dev/null || true)
    echo "$reply"
    b network cc log | grep api.anthropic.com
    local screen
    screen=$(terminal --timeout 10 --timeout-ok -- "$banka" run claude --name cc)
    grep -v '^ *$' <<<"$screen" | head -30
    # Words are placed with cursor movements instead of spaces.
    screen=$(tr -d '[:space:]' <<<"$screen")
    contains ClaudeMax "$screen"
    lacks APIUsage "$screen"
    b rm -f cc >/dev/null
}

test_codex() {
    b create codex --name cx --memory 2G
    contains codex "$(b exec cx -- codex --version)"
    b rm -f cx >/dev/null
}

test_docker() {
    b create shell --name dock --memory 2G --docker
    b exec dock -- sh -c 'for i in $(seq 50); do docker info >/dev/null 2>&1 && break; sleep 0.2; done
        for i in public.ecr.aws/docker mirror.gcr.io docker.io; do
            docker pull -q $i/library/alpine:3 && docker tag $i/library/alpine:3 test && break
        done
        docker run --rm test echo from-container
        docker run --rm test wget -qO- http://example.com | grep -i "example domain"
        sudo tail -50 /var/log/banka/dockerd.log' >"$work/docker.log" 2>&1 || true
    grep -q from-container "$work/docker.log" && grep -qi "<title>example domain" "$work/docker.log" ||
        fail "$(cat "$work/docker.log")"
    b rm -f dock >/dev/null
}

test_speed() {
    b stop box
    echo "cold start of an existing sandbox, including the first command:"
    for _ in 1 2 3; do
        time in_box true
        b stop box
    done
    in_box true
    echo "a command in a running sandbox:"
    time in_box true
    echo "files:"
    in_box sh -c 'dd if=/dev/zero of=big bs=1M count=512 2>&1 | tail -1; dd if=big of=/dev/null bs=1M 2>&1 | tail -1; rm big'
    in_box bash -c 'mkdir many; time (for i in $(seq 2000); do echo $i > many/$i; done); time cat many/* >/dev/null; time rm -r many'
    echo "npm install, first on the sandbox's disk, then in the project, then git status there:"
    in_box bash -c 'mkdir ~/n n; TIMEFORMAT="%1R s"
        cd ~/n && npm init -y >/dev/null && npm install --silent typescript eslint vite && rm -r node_modules
        time npm ci --silent; cp package*.json "$OLDPWD/n"; cd "$OLDPWD/n"; time npm ci --silent
        cd ..; time git status >/dev/null; time git status >/dev/null; time rm -r n'
    echo "network:"
    in_box curl -so /dev/null -w '%{speed_download} bytes/s\n' https://nodejs.org/dist/v24.0.0/node-v24.0.0-linux-x64.tar.xz
}

prepare
all=(create identity visibility live_rules network secrets claude_login ports copy terminal persistence chats options isolation
    shares setup idle images speed claude codex docker)
[ $# -gt 0 ] && all=(create "$@")
for t in "${all[@]}"; do
    echo "==== $t"
    # Not as a condition, which would switch off -e inside.
    set +e
    (set -e; "test_$t")
    code=$?
    set -e
    if [ $code = 0 ]; then
        echo "ok    $t"
    else
        echo "FAIL  $t"
        failed+=("$t")
        for s in $(b ls --quiet); do b logs "$s" | tail -20; b logs --kernel "$s" | tail -20; done
        [ "$t" = create ] && break
    fi
done
echo
if [ ${#failed[@]} -gt 0 ]; then
    tail -40 "$BANKA_HOME/templates/build.log" 2>/dev/null || true
    echo "failed: ${failed[*]}"
    exit 1
fi
echo "all passed"
