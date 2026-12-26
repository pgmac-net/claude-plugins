"""Programs the mutation classifier learned after the offline sweep (homelabia#740, homelabia#741)."""

from __future__ import annotations

import time

import pytest
import shell_mutations

CHANGES = """
kubectl run canary --image=busybox --restart=Never -- true
kubectl --context main -n shop run canary --image=busybox
kubectl --request-timeout 5s --as admin run canary --image=busybox
kubectl debug node/node-a --image=busybox
kubectl expose deployment app-x --port 80
kubectl autoscale deployment app-x --max 3
kubectl certificate approve csr-a
kubectl certificate deny csr-a
kubectl cp ./app.conf shop/app-x-0:/etc/app.conf
kubectl -n shop cp ./app.conf app-x-0:/etc/app.conf -c app
kubectl cp -c app ./app.conf app-x-0:/etc/app.conf
kubectl cp app-x-0:/data/a /etc/app.conf
systemctl reset-failed app-x
ssh host-a 'sudo -n systemctl reset-failed app-x.service; echo $?'
systemctl set-property app-x MemoryMax=1G
systemctl set-default multi-user.target
systemctl daemon-reexec
systemctl edit app-x
systemctl --user revert app-x
find /srv -name '*.gz' -delete
ssh host-a "find /srv -type f -delete"
crontab -r
crontab /tmp/jobs
crontab -u app -e
echo '* * * * * true' | crontab -
useradd deploy
sudo usermod -aG docker deploy
userdel deploy
groupadd ops
chpasswd < /tmp/x
passwd deploy
sysctl -w vm.swappiness=10
sysctl vm.swappiness=10
sysctl -p
sysctl --system
sysctl -qw vm.swappiness=10
psql -h db-a -c "DROP TABLE sessions"
psql -d app -c "SELECT 1; UPDATE users SET active = false"
psql --command="delete from users"
psql -qAtc "TRUNCATE sessions"
psql -c "WITH gone AS (DELETE FROM a RETURNING *) SELECT * FROM gone"
psql -c "EXPLAIN ANALYZE DELETE FROM a"
psql -c "SELECT pg_terminate_backend(12)"
psql -c "SELECT 1 /* x */; /* y */ VACUUM a"
psql -c '\\! touch x'
psql -c "\\copy a from '/tmp/a.csv'"
psql -c "SELECT * INTO b FROM a"
psql -c "SELECT 'it''s'; DROP TABLE a"
mysql -e "GRANT ALL ON app.* TO x"
mysql -uroot -e "SET GLOBAL read_only = 1"
mariadb --execute "INSERT INTO a VALUES (1)"
curl -X DELETE http://api-a/v1/items/3
curl -sXDELETE http://api-a/v1/items/3
curl -s --request PUT http://api-a/v1/items/3
curl --request=PATCH http://api-a/v1/items/3
curl -s -d state=off http://api-a/api/switch
curl -sd state=off http://api-a/api/switch
curl --data-raw '{}' http://api-a/api/switch
curl --json '{}' http://api-a/api/switch
curl -F file=@a http://api-a/upload
curl -T app.conf http://api-a/app.conf
curl -s -X POST http://prom-a/api/v1/admin/tsdb/delete_series
curl -d a=b http://prom-a/api/v1/query http://api-a/api/switch
curl -X DELETE http://prom-a/api/v1/query
curl -K /tmp/req.cfg
curl -G -X POST -d a=b http://api-a/api/switch
curl -X "$METHOD" http://api-a/api/switch
wget --method=PUT --body-data=x http://api-a/config
wget --post-data x=1 http://api-a/config
wget --method DELETE http://api-a/config
argocd app sync shop
argocd --server argo-a app delete shop
argocd app set shop -p a=b
argocd app actions run shop restart --kind Deployment
argocd cluster rm main
argocd repo add https://git-a/x
scp app.conf host-a:/etc/app.conf
scp -P 2222 app.conf deploy@host-a:
scp app.conf scp://host-a/app.conf
rsync -a --delete ./site/ host-a:/srv/site/
rsync -ae 'ssh -p 22' ./site/ host-a:/srv/site/
rsync -a ./site/ rsync://host-a/site/
rsync -a ./conf/ /etc/app/
cp new.conf /etc/nginx/nginx.conf
sudo cp -t /etc/nginx new.conf
sudo cp --target-directory=/etc/nginx new.conf
cp a.conf /tmp/../etc/app.conf
cp -r build /usr/local/share/app
install -m 0644 app.service /etc/systemd/system/app.service
install -d /etc/app
gh pr merge 12 --repo o/r --squash
gh -R o/r pr merge 12
gh workflow run deploy.yml --repo o/r
gh api -X PATCH repos/o/r -f archived=true
gh api repos/o/r/issues -f title=x
gh api --method=DELETE repos/o/r/git/refs/heads/x
gh api -XPUT repos/o/r/topics
gh api repos/o/r/dispatches --input body.json
gh api graphql -f query='mutation { closeIssue(input: {}) { clientMutationId } }'
gh api graphql -F query=@q.graphql
gh api graphql --input q.json
gh repo delete o/r --yes
gh release delete v1 --repo o/r
gh issue delete 3
gh cache delete --all
""".strip().splitlines()

READS = """
kubectl get pods -n debug
kubectl logs run-abc -n shop
kubectl get pod cp
kubectl -n run get pods
kubectl certificate --help
kubectl cp shop/app-x-0:/data/log /tmp/log
kubectl cp app-x-0:/data/log ./log -c app
kubectl describe pod debug
systemctl status app-x
systemctl is-failed app-x
systemctl --failed
systemctl list-timers --all
find /srv -name '*.gz' -mtime +7
find /srv -name -delete.txt
crontab -l
crontab -u app -l
crontab -lu app
passwd -S deploy
sysctl vm.swappiness
sysctl -n net.ipv4.ip_forward
sysctl -a
psql -h db-a -c "SELECT count(*) FROM sessions"
psql -c "select last_update, 'drop table a' from t"
psql -c '\\dt+'
psql -c "SHOW work_mem"
psql -c "EXPLAIN SELECT 1"
psql -c "-- update nothing"
psql -Atc "WITH a AS (SELECT 1) SELECT * FROM a"
psql -l
mysql -e "SHOW GRANTS"
mysql -uroot -e "SELECT 1; SHOW TABLES"
curl -s http://api-a/v1/items/3
curl -sI https://api-a
curl -X GET http://api-a/v1/items
curl -sS -o /tmp/d.out -w '%{http_code}' http://api-a/d
curl -H 'X-Delete: DELETE' -A curl-d http://api-a/d
curl -sG --data-urlencode 'query=up' http://prom-a/api/v1/query
curl -s -X POST http://prom-a:9090/api/v1/query --data 'query=up'
curl -s -d 'query=up' 'http://prom-a/prometheus/api/v1/query_range?x=1'
curl -m 5 -fsS http://api-a/health
wget -qO- http://api-a/health
wget --method=GET http://api-a/health
argocd app get shop
argocd app diff shop
argocd app list
argocd app wait shop
argocd --server argo-a app history shop
argocd version
argocd cluster list
scp host-a:/var/log/app.log /tmp/
scp host-a:/var/log/app.log ./a:b
rsync -an --delete ./site/ host-a:/srv/site/
rsync --dry-run -a ./site/ host-a:/srv/site/
rsync -a host-a:/srv/site/ ./site/
cp a.txt b.txt
cp /etc/app.conf /tmp/app.conf
cp -t /tmp/x /etc/app.conf
cp /tmp/x.png /var/tmp/x.png
cp /tmp/x.png /var/lib/sre-harness/gateway/incident-evidence/i-1/x.png
gh issue view 12 --repo o/r
gh issue create --repo o/r --title "delete the pod" --body x
gh issue comment 12 --repo o/r --body-file /tmp/x.md
gh issue close 12
gh issue edit 12 --add-label delete
gh pr create --title "Merge the thing" --body x
gh pr view 12 --json merged
gh pr list --search merge
gh workflow view deploy.yml
gh workflow list
gh run list --workflow run
gh api repos/o/r
gh api -X GET search/issues -f q=x
gh api repos/o/r/pulls --jq '.[].title'
gh api graphql -f query='query { viewer { login } }'
gh api graphql -f query='{ viewer { login } }' -F owner=o
""".strip().splitlines()


@pytest.mark.parametrize("command", CHANGES)
def test_a_change_is_reported(command):
    assert shell_mutations.is_mutation(command)


@pytest.mark.parametrize("command", READS)
def test_a_similar_command_that_only_reads_is_not(command):
    assert not shell_mutations.is_mutation(command)


@pytest.mark.parametrize(
    "command",
    [
        "kubectl run x --image=b -- sh -c 'echo",
        "find /srv -delete; echo 'cut",
        "curl -s -X DELETE http://api-a/v1/items/3 -H 'X",
        "argocd app sync shop --label 'a",
        "gh pr merge 12 --body 'done",
        "crontab -r; echo 'cut",
    ],
)
def test_a_line_that_does_not_parse_is_still_reported(command):
    assert shell_mutations.units(command) is None
    assert shell_mutations.is_mutation(command)


@pytest.mark.parametrize(
    ("command", "changes"),
    [
        ("find /srv -name x -exec rm {} + -delete", 1),
        ("find /srv -name x -exec rm {} ';' -delete", 2),
        ("find /srv -exec echo {} \\; -name x -delete", 1),
        ("find /srv -exec echo {} \\; -exec rm {} \\;", 1),
        ("find /srv -exec echo {} \\; -exec cat {} \\;", 0),
    ],
)
def test_find_is_judged_past_the_end_of_an_exec(command, changes):
    assert sum(len(unit.hits) for unit in shell_mutations.units(command)) >= changes
    assert shell_mutations.is_mutation(command) == bool(changes)


@pytest.mark.parametrize(
    "command",
    [
        r"""psql -c "SELECT E'\''; DROP TABLE a; --'" """,
        """mysql -e 'SELECT "\'"\'"\'"; DROP TABLE a; SELECT "\'"\'"\'"' """,
        "mysql -e 'SELECT 1--1; DROP TABLE a'",
        "mysql -e '/*!50000 DROP TABLE a */'",
        "mysql -e \"SELECT 1 # '\n; DROP TABLE a # '\"",
        "mysql -e \"SET PASSWORD FOR x = 'y'\"",
        'psql -c "$SQL"',
        'psql -c "$(cat fix.sql)"',
        'gh api graphql -f query="$(cat q.graphql)"',
        "curl -X DELETE http://api-a/1 --next -X GET http://api-a/2",
        "curl -d a=b http://api-a/1 -: -G http://api-a/2",
        "cp a.conf //etc/app.conf",
        "install -d /etc/app /tmp/x",
        "adduser -S app",
        "rsync -a --link-dest /srv/old ./a host-a:/srv/new --max-size 10m",
        # homelabia#742
        "mysql --te=/etc/x -e 'SELECT 1'",
        "mysql --te /etc/x -e 'SELECT 1'",
        r"""psql -c "\copy (WITH a AS (SELECT E'\''), b AS (DELETE FROM t RETURNING 'x') TABLE b) to stdout" """,
        "psql -c \"\\copy (SELECT 1 /* ' */, 2 FROM (DELETE FROM t) /* ' */) to stdout\"",
        "HOME+=/x bash -c 'cp app.conf $HOME/app.conf'",
        "HOME[0]=/etc bash -c 'cp app.conf $HOME/app.conf'",
        "export HOME=/etc OTHER; bash -c 'cp app.conf $HOME/app.conf'",
        "export HOME; HOME=/etc; bash -c 'cp app.conf $HOME/app.conf'",
        # From the review of the third commit.
        "psql -c '/* x */ VACUUM a --x'",
        "psql -c 'SELECT 1 --x\n; /* x */ VACUUM a'",
        "mysql -e '# x\nVACUUM a'",
        "wget --hsts -O /etc/x http://api-a/x",
        "wget --hsts --post-data x=1 http://api-a/x",
        "wget --exec --method=DELETE http://api-a/x",
        "mysql --init_command='DROP TABLE a' -e 'SELECT 1'",
        "mysql --loose-init-command='DROP TABLE a' -e 'SELECT 1'",
        "mysql --init-comm='DROP TABLE a' -e 'SELECT 1'",
        "mysql --pag=sh -e 'SELECT 1'",
        "mysql --loose_execute='DROP TABLE a'",
        "psql -c '\\copy (DELETE FROM a RETURNING *) to stdout'",
        'psql -c "\\copy ($SQL) to stdout"',
        "read HOME < x; cp app.conf $HOME/app.conf",
        "for HOME in /etc; do cp app.conf $HOME/app.conf; done",
        "printf -v HOME /etc; cp app.conf $HOME/app.conf",
        "export HOME=/etc; bash -c 'cp app.conf $HOME/app.conf'",
        "HOME=/etc bash -c 'cp app.conf $HOME/app.conf'",
        "env HOME=/etc bash -c 'cp app.conf $HOME/app.conf'",
        "sudo env TMPDIR=/etc sh -c 'cp app.conf $TMPDIR/app.conf'",
        # From the review of the second commit.
        r"mysql -e 'SELECT 1 \G \! touch x'",
        "mysql -e 'SELECT 1\\G\nsystem touch x'",
        "mysql -f app < fix.sql",
        "mysql -c app < fix.sql",
        "psql -e app < fix.sql",
        "mysql --pager='sh' -e 'SELECT 1'",
        "mysql --tee=/etc/x -e 'SELECT 1'",
        "mysql --init-command='DROP TABLE a' -e 'SELECT 1'",
        "psql -c \"\\copy a to program 'x to stdout'\"",
        "psql -c \"\\copy a from '/tmp/to stdout'\"",
        "psql -c \"\\copy (select 1) to '/etc/x' (a) to stdout\"",
        "HOME=/etc; cp app.conf $HOME/app.conf",
        "; ".join(f"test -e {n} && HOME=/x{n}" for n in range(70)) + "; cp app.conf $HOME/app.conf",
        "HOME=$(pick); cp app.conf $HOME/app.conf",
        "test -d /x && HOME=$X; cp app.conf ${HOME}/app.conf",
        "cd /etc; cp app.conf $PWD/app.conf",
        "curl -D /etc/x http://api-a/x",
        "curl -sc /etc/x http://api-a/x",
        "curl --trace-ascii /etc/x http://api-a/x",
        "curl --stderr /etc/x http://api-a/x",
        "wget -o /etc/x http://api-a/x",
        "wget --append-output=/etc/x http://api-a/x",
        "wget -O /etc/x -O /tmp/x http://api-a/x",
        "wget -e post_data=x http://api-a/x",
        "psql -c \"SELECT 1 --'\n; DROP TABLE a; --'\"",
        "psql -c \"SELECT 1 /* /* */ ' */; DROP TABLE a; --'\"",
        r"mysql -e '\W DROP TABLE a'",
        r"mysql -e '\W; VACUUM'",
        "psql -c '\\d\nDROP TABLE a'",
        "psql -o '|sh' -c 'SELECT 1'",
        "psql -o /etc/app.conf -c 'SELECT 1'",
        "psql --output=/etc/app.conf -c 'SELECT 1'",
        "psql -L /etc/app.log -c 'SELECT 1'",
        "sysctl -f /tmp/x.conf",
        "find /srv -fprint /etc/app.list",
        "find /srv -exec echo {} \\; -fprintf /etc/app.list '%p'",
        "D=/etc; find /srv -fls $D/app.list",
        # From the review of the first commit.
        "psql -d app -f fix.sql",
        "psql --file=fix.sql",
        "psql -d app < fix.sql",
        "psql <<EOF\nDROP TABLE a;\nEOF",
        "cat fix.sql | mysql app",
        "ssh host-a 'sudo -u postgres psql -f /tmp/fix.sql'",
        "cp app.conf $DEST",
        'cp app.conf "$DEST/app.conf"',
        "D=/etc; cp app.conf $D/app.conf",
        "D=/tmp; test -d /x && D=/etc; cp app.conf ${D}/app.conf",
        "scp app.conf $DEST",
        "curl -so /etc/app.conf http://api-a/app.conf",
        "curl --output-dir /usr/local/bin -O http://api-a/tool",
        "wget -O /usr/local/bin/tool http://api-a/tool",
        "wget -P /etc/app http://api-a/app.conf",
        "wget --directory-prefix=/etc/app http://api-a/app.conf",
        r"""psql -c "\\copy a to program 'sh -c x'" """,
        r"""psql -c "\\copy a to '/etc/app.conf'" """,
        r"""psql -c "SELECT 1 \\g |sh" """,
        r"psql -c '\setenv PAGER x'",
        "mysql -e 'RESET MASTER'",
        "mysql -e 'START REPLICA'",
        "mysql -e '/*M! DROP TABLE a */'",
        "mysql -e 'SET PERSIST_ONLY x = 1'",
        "cp --target=/etc app.conf",
        "cp --t /etc app.conf",
        "psql --comm 'DROP TABLE a'",
        "wget --meth=DELETE http://api-a/1",
        "sysctl --writ x=1",
        "rsync -a --remove-source-files host-a:/srv/a ./a",
        "rsync --partial ./a host-a:/srv/a",
        "find /srv -exec echo {} + -exec rm {} +",
    ],
)
def test_a_change_cannot_hide_behind_quoting_or_a_second_request(command):
    assert shell_mutations.is_mutation(command)


@pytest.mark.parametrize(
    "command",
    [
        "psql --version",
        "mysql --table -e 'SELECT 1'",
        "mysql --password=x -e 'SELECT 1'",
        "psql -c \"\\\\copy (select 'delete', b from c) to stdout\"",
        "psql -c '\\\\copy (select a from b) to stdout with csv'",
        "curl -D /tmp/h -c /tmp/jar http://api-a/x",
        "curl -D - -so /dev/null http://api-a/x",
        "wget -e robots=off -qO- http://api-a/x",
        "wget --hsts -O /tmp/x http://api-a/x",
        "bash -c 'cp app.conf $HOME/app.conf'",
        "psql -c '/* x */ SELECT 1'",
        "psql -o /tmp/out -c 'SELECT 1'",
        r"mysql -e '\W SELECT 1'",
        "find /srv -fprint /tmp/list",
        'psql -c "SELECT 1 -- update this later"',
        "psql -l",
        "D=/tmp/x; cp app.conf $D/app.conf",
        "cp /etc/app.conf $HOME/x",
        "cp a.png $CLAUDE_JOB_DIR/tmp/",
        "curl -so $CLAUDE_JOB_DIR/tmp/x http://api-a/x",
        "wget -O /tmp/x http://api-a/x",
        "mysql -e 'SHOW STATUS\\\\G'",
        "mysql -e 'START TRANSACTION; SELECT 1; COMMIT'",
        "psql -c '\\\\copy a to stdout'",
        "timeline.py add --text 'psql was down for an hour'",
    ],
)
def test_reads_near_those_changes_still_pass(command):
    assert not shell_mutations.is_mutation(command)


def test_rules_stay_fast_on_long_arguments():
    started = time.monotonic()
    for text in ("/*" * 9000, "\\\\G" * 6000, "'" * 19000, "-- " * 6000, "(" * 19000, "\\copy " * 2700):
        shell_mutations.is_mutation(f'psql -c "{text}"')
    shell_mutations.is_mutation("curl " + "http://a/api/v1/" * 1100 + " -d x")
    shell_mutations.is_mutation("kubectl debug " * 1300 + "'")
    assert time.monotonic() - started < 5
