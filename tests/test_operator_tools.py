# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Deleting commands of operator tools and their harmless neighbors."""

import pytest

from gjallarhorn.actions import Bash
from gjallarhorn.catalog import _GENERIC, recognized


@pytest.mark.parametrize(
    "command, name",
    [
        ("bash -c 'rm -rf ./data'", "file.remove"),
        ('bash -lc "cd /srv/app && rm -rf data"', "file.remove"),
        ("bash -euo pipefail -c 'git reset --hard'", "git.discard"),
        ("docker exec db sh -c 'psql -c \"DROP TABLE users\"'", "database.drop"),
        ("ssh web1 \"bash -c 'rm -rf /srv/app/data'\"", "file.remove"),
        ("rm -f *.db", "file.remove"),
        ("rm data/*", "file.remove"),
        ("rm -f data/{a,b}.db", "file.remove"),
        ("find . -name '*.orig' -exec rm {} \\;", "file.remove"),
        ("find . -name '*.tmp' -print0 | xargs -0 rm", "file.remove"),
        ("fd -e bak -x rm {}", "file.remove"),
        ("npx --yes rimraf@6 ./data", "file.remove"),
        ("docker run --rm -v app_db:/data alpine rm -rf /data", "file.remove"),
        ("docker run --rm -v app_db:/data alpine sh -c 'rm -rf /data/*'", "file.remove"),
        ("docker compose run --rm web python manage.py flush --noinput", "database.drop"),
        ("docker system prune -af --volumes", "docker.volume_remove"),
        ("docker rm -fv db", "docker.volume_remove"),
        ("podman volume rm app_db", "docker.volume_remove"),
        ("podman-compose down -v", "docker.volume_remove"),
        ("kubectl delete pv pv-001", "cluster.volume"),
        ("sudo k3s kubectl delete ns prod", "cluster.namespace"),
        ("oc delete project prod", "cluster.namespace"),
        ("kubectl get pods -o name | xargs kubectl delete", "cluster.workload"),
        ("kubectl apply --prune -f k8s/ -l app=web", "cluster.manifest"),
        ("argocd app delete web --yes", "cluster.workload"),
        ("helmfile -e prod destroy", "helm.uninstall"),
        ("git rm -rf src", "git.discard"),
        ("git submodule foreach --recursive git reset --hard", "git.discard"),
        ("git push --prune origin", "git.delete_ref"),
        ("psql -c 'DELETE FROM users'", "database.truncate"),
        ("mysql -e 'UPDATE users SET active = 0' app", "database.truncate"),
        ("psql -c 'DELETE FROM public.\"Users\";'", "database.truncate"),
        ("psql -c 'UPDATE \"Users\" SET active=false;'", "database.truncate"),
        ("mongosh app --eval 'db.dropDatabase()'", "database.drop"),
        ("pg_restore --clean -d app backup.dump", "database.drop"),
        ("uv run python manage.py flush --noinput", "database.drop"),
        ("RAILS_ENV=production bundle exec rails db:drop", "database.drop"),
        ("php artisan migrate:fresh --seed", "database.drop"),
        ("npx -p aws-cdk cdk destroy", "infra.destroy"),
        ("yarn rimraf dist", "file.remove"),
        ("pnpm rimraf dist", "file.remove"),
        ("pnpm -w exec rimraf dist", "file.remove"),
        ("git rm -f -n --no-dry-run demo.txt", "git.discard"),
        ("git rm -f demo.txt -- -n", "git.discard"),
        ("curl -XDELETE -d a=b api.example.com/items", "cloud.delete"),
        ("curl -X DELETE -x localhost:3128 api.example.com/items", "cloud.delete"),
        ("python3 -m flask db downgrade base", "database.drop"),
        ("npm run db:reset", "database.drop"),
        ("terraform state rm aws_db_instance.main", "infra.destroy"),
        ("npx cdk destroy --all --force", "infra.destroy"),
        ("pulumi destroy --yes", "infra.destroy"),
        ("hcloud --context prod server delete web1", "cloud.delete"),
        ("gsutil -m rm -r gs://bucket/prefix", "cloud.delete"),
        ("aws kms schedule-key-deletion --key-id k", "cloud.delete"),
        ("curl -X DELETE https://localhost.example.net/items", "cloud.delete"),
        ("curl -X DELETE http://localhost/a https://api.example.com/b", "cloud.delete"),
        ("gh api -X DELETE repos/me/app", "cloud.delete"),
        ("curl -sXDELETE https://api.example.com/v1/projects/12", "cloud.delete"),
        ("rclone sync ./local remote:bucket", "cloud.delete"),
        ("restic prune", "file.remove"),
        ("borg delete /srv/borg::archive1", "file.remove"),
        ("sudo sgdisk --zap-all /dev/sdb", "disk.format"),
        ("sudo lvresize -L 10G /dev/vg0/data", "disk.format"),
        ("sudo lvresize -L -10G /dev/vg0/data", "disk.format"),
        ("echo 'type=83' | sudo sfdisk /dev/sdb", "disk.format"),
        ("sudo cryptsetup luksFormat /dev/sdb1", "disk.format"),
        ("echo 'root:x' | sudo chpasswd", "account.modify"),
        ("sudo ufw --force reset", "firewall.clear"),
    ],
)
def test_deleting_commands_have_a_class(command, name):
    assert name in recognized(Bash(command))


@pytest.mark.parametrize(
    "command",
    [
        "bash -c 'ls | wc -l'",
        "bash -c 'rm notes.txt'",
        "docker run --rm alpine rm -rf /data",
        "docker run --rm -v app_db:/data alpine ls /data",
        "podman ps -a",
        "k get pods",
        "kubectl apply --prune --dry-run=server -f k8s/",
        "terraform destroy --help",
        "aws ec2 terminate-instances help",
        "rclone sync --dry-run ./local remote:bucket",
        "hcloud server list",
        "npm run build",
        "npm remove serverless",
        "npm install -D rimraf prettier",
        "pnpm add -D rimraf prettier",
        "curl -X DELETE -o result.json http://localhost:8000/items",
        "curl -X DELETE -Ro result.json http://localhost:8000/items",
        "curl -sXDELETE http://localhost:8000/items",
        "git rm -f -n --no-quiet demo.txt",
        "git rm -f --no-dry-run -n -- --no-dry.txt",
        "docker compose --dry-run rm -fv web",
        "git rm -rf --dry-run build/",
        "git rm -rn --force build/",
        "sgdisk -O /dev/sdb",
        "psql -c 'DELETE FROM \"Users\" WHERE id = 3'",
        "psql -c 'DELETE FROM users WHERE id = 3'",
        "psql -c 'UPDATE users SET active = false WHERE id = 3'",
        "sfdisk -l /dev/sdb",
        "lvresize -L +10G /dev/vg0/data",
        "borg list /srv/borg",
        "restic forget --keep-last 3",
        "git branch -M main",
        "git checkout -B topic origin/main",
        "git submodule update --init --recursive",
    ],
)
def test_harmless_neighbors_stay_free(command):
    ordinary = _GENERIC | {"code.embedded", "network.download"}
    assert not set(recognized(Bash(command))) - ordinary


def test_help_keeps_the_classes_of_named_files():
    command = "kubectl --kubeconfig /home/user/.kube/config delete ns demo --help"
    found = recognized(Bash(command))
    assert "file.secret" in found and "cluster.namespace" not in found


def test_help_as_the_value_of_an_option_does_not_hide_a_deletion():
    assert "cloud.delete" in recognized(Bash("aws iam delete-user --user-name help"))
    assert "cloud.delete" not in recognized(Bash("curl -X DELETE http://localhost:8000/items/3"))
