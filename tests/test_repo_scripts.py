"""Quick tests of the packaging and the scripts, without Docker or network."""
from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args: str, cwd: Path = ROOT, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True, timeout=30)


def test_tous_les_scripts_shell_sont_syntaxiquement_valides():
    scripts = sorted(ROOT.glob("**/*.sh"))
    assert scripts
    for script in scripts:
        if any(part in {".venv", ".git"} for part in script.parts):
            continue
        result = run("bash", "-n", str(script))
        assert result.returncode == 0, f"{script}: {result.stderr}"


def test_installer_dry_run_ne_demarre_rien():
    result = run("bash", "scripts/install.sh", "--dry-run")
    assert result.returncode == 0, result.stderr
    assert "Dry-run" in result.stdout
    assert "uv sync --group lab --group dev" in result.stdout
    assert "SLACK_BOT_TOKEN" in result.stdout


def test_generation_env_idempotente_et_privee(tmp_path: Path):
    scripts = tmp_path / "lab" / "scripts"
    scripts.mkdir(parents=True)
    source = ROOT / "lab" / "scripts" / "_env.py"
    target = scripts / "_env.py"
    target.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")

    first = run(sys.executable, str(target))
    assert first.returncode == 0, first.stderr
    env_file = tmp_path / "lab" / ".env.lab"
    initial = env_file.read_text(encoding="utf-8")
    second = run(sys.executable, str(target))
    assert second.returncode == 0, second.stderr
    assert env_file.read_text(encoding="utf-8") == initial
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600
    for key in ("ELASTIC_PASSWORD", "OPENCTI_ADMIN_TOKEN", "GLPI_ADMIN_PASSWORD", "GLPI_PORT"):
        assert f"{key}=" in initial

    # A required but empty key is regenerated instead of causing a Compose error.
    emptied = "\n".join(
        "ELASTIC_PASSWORD=" if line.startswith("ELASTIC_PASSWORD=") else line
        for line in initial.splitlines()
    ) + "\n"
    env_file.write_text(emptied, encoding="utf-8")
    third = run(sys.executable, str(target))
    assert third.returncode == 0, third.stderr
    regenerated = env_file.read_text(encoding="utf-8")
    password_line = next(line for line in regenerated.splitlines() if line.startswith("ELASTIC_PASSWORD="))
    assert password_line != "ELASTIC_PASSWORD="


def test_bootstrap_hors_clone_exige_lurl_du_depot(tmp_path: Path):
    script = tmp_path / "install.sh"
    script.write_text((ROOT / "install.sh").read_text(encoding="utf-8"), encoding="utf-8")
    env = os.environ.copy()
    env.pop("SOC_TRIAGE_REPO", None)
    result = run("bash", str(script), cwd=tmp_path, env=env)
    assert result.returncode == 2
    assert "SOC_TRIAGE_REPO is required" in result.stderr


def test_compose_epingle_les_images_et_evite_les_noms_en_dur():
    compose = (ROOT / "lab" / "docker-compose.yml").read_text(encoding="utf-8")
    assert ":latest" not in compose
    assert "container_name:" not in compose
    assert "127.0.0.1:${ES_PORT:-9200}:9200" in compose


def test_agent_status_et_stop_fonctionnent_sans_venv(tmp_path: Path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for name in ("common.sh", "agent.sh"):
        (scripts / name).write_text((ROOT / "scripts" / name).read_text(encoding="utf-8"), encoding="utf-8")
    for action in ("status", "stop"):
        result = run("bash", str(scripts / "agent.sh"), action, cwd=tmp_path)
        assert result.returncode == 0, result.stderr
        assert "triage" in result.stdout and "slack" in result.stdout


def test_project_compose_unique_par_installation(tmp_path: Path):
    names = []
    for name in ("clone-a", "clone-b"):
        scripts = tmp_path / name / "scripts"
        scripts.mkdir(parents=True)
        for filename in ("common.sh", "env_parser.py"):
            (scripts / filename).write_text((ROOT / "scripts" / filename).read_text(encoding="utf-8"), encoding="utf-8")
        result = run("bash", "-c", '. "$1"; printf "%s" "$COMPOSE_PROJECT_NAME"', "_", str(scripts / "common.sh"))
        assert result.returncode == 0, result.stderr
        names.append(result.stdout)
    assert names[0] != names[1]
    assert all(name.startswith("soc-triage-") for name in names)


def test_load_env_ne_execute_pas_le_contenu(tmp_path: Path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for filename in ("common.sh", "env_parser.py"):
        (scripts / filename).write_text((ROOT / "scripts" / filename).read_text(encoding="utf-8"), encoding="utf-8")
    marker = tmp_path / "pwned"
    (tmp_path / ".env").write_text(f'SAFE="hello world"\nEVIL=$(touch {marker})\n', encoding="utf-8")
    result = run("bash", "-c", '. "$1"; load_root_env; printf "%s|%s" "$SAFE" "$EVIL"', "_", str(scripts / "common.sh"))
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"hello world|$(touch {marker})"
    assert not marker.exists()


def test_load_env_refuse_un_fichier_non_utf8(tmp_path: Path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for filename in ("common.sh", "env_parser.py"):
        (scripts / filename).write_text((ROOT / "scripts" / filename).read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / ".env").write_bytes(b"SAFE=avant\n\xff\nAPRES=ne-doit-pas-etre-charge\n")
    result = run(
        "bash", "-c",
        '. "$1"; load_root_env || exit 1; printf "SAFE=%s APRES=%s" "${SAFE:-}" "${APRES:-}"',
        "_", str(scripts / "common.sh"),
    )
    assert result.returncode != 0
    assert "cannot parse" in result.stderr
    assert "SAFE=avant" not in result.stdout
    assert "APRES=ne-doit-pas-etre-charge" not in result.stdout


def test_controle_port_distingue_conflit_et_rerun():
    common = str(ROOT / "scripts" / "common.sh")
    conflit = run("bash", "-c", '. "$1"; port_is_listening() { return 0; }; docker() { return 0; }; check_port_available 9200 ES', "_", common)
    assert conflit.returncode != 0
    assert "another installation" in conflit.stderr

    rerun = run("bash", "-c", '. "$1"; port_is_listening() { return 0; }; docker() { printf "127.0.0.1:9200->9200/tcp\\n"; }; check_port_available 9200 ES', "_", common)
    assert rerun.returncode == 0, rerun.stderr
    assert "reusing" in rerun.stdout


def test_agent_start_check_stop_avec_processus_factice(tmp_path: Path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for filename in ("common.sh", "agent.sh", "env_parser.py"):
        (scripts / filename).write_text((ROOT / "scripts" / filename).read_text(encoding="utf-8"), encoding="utf-8")
    python_bin = tmp_path / ".venv" / "bin" / "python"
    python_bin.parent.mkdir(parents=True)
    python_bin.symlink_to(sys.executable)
    lab_scripts = tmp_path / "lab" / "scripts"
    lab_scripts.mkdir(parents=True)
    (lab_scripts / "03_triage_loop.py").write_text(
        'import time\nprint("[03] Agent: fake", flush=True)\ntime.sleep(60)\n', encoding="utf-8"
    )
    package = tmp_path / "lab" / "soc_triage_lab"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "config.py").write_text("def slack_configured():\n    return False\n", encoding="utf-8")
    (tmp_path / ".env").write_text("SOC_TRIAGE_MOCK=1\nSLACK_DRY_RUN=1\n", encoding="utf-8")
    agent = scripts / "agent.sh"

    try:
        started = run("bash", str(agent), "start", cwd=tmp_path)
        assert started.returncode == 0, started.stderr + started.stdout
        assert "active and ready" in started.stdout
        checked = run("bash", str(agent), "check", cwd=tmp_path)
        assert checked.returncode == 0, checked.stderr + checked.stdout
        pid = int((tmp_path / "lab" / "state" / "triage.pid").read_text())
        assert run("ps", "-ww", "-p", str(pid), "-o", "command=").stdout.strip()
    finally:
        run("bash", str(agent), "stop", cwd=tmp_path)
    stopped = run("bash", str(agent), "status", cwd=tmp_path)
    assert "triage: stopped" in stopped.stdout
    assert not (tmp_path / "lab" / "state" / "triage.pid").exists()


def test_agent_stop_secours_utilise_des_comparaisons_litterales(tmp_path: Path):
    root = tmp_path / "clone [lit]*?"
    scripts = root / "scripts"
    scripts.mkdir(parents=True)
    for name in ("common.sh", "agent.sh"):
        (scripts / name).write_text((ROOT / "scripts" / name).read_text(encoding="utf-8"), encoding="utf-8")
    python_bin = root / ".venv" / "bin" / "python"
    python_bin.parent.mkdir(parents=True)
    python_bin.symlink_to(sys.executable)
    lab_scripts = root / "lab" / "scripts"
    lab_scripts.mkdir(parents=True)
    fake_script = lab_scripts / "03_triage_loop.py"
    fake_script.write_text("import time\ntime.sleep(60)\n", encoding="utf-8")

    process = subprocess.Popen(
        [str(python_bin), str(fake_script)], cwd=root,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        # Wait until exec is visible in ps; a fixed short sleep is racy on Linux.
        deadline = time.time() + 5
        while time.time() < deadline:
            assert process.poll() is None
            command = run("ps", "-ww", "-p", str(process.pid), "-o", "command=").stdout
            if str(python_bin) in command and fake_script.name in command:
                break
            time.sleep(0.05)
        else:
            raise AssertionError(f"Child command not visible in ps: {command}")
        # No pidfile: only the ps-enumeration fallback can stop this process.
        result = run("bash", str(scripts / "agent.sh"), "stop", cwd=root)
        assert result.returncode == 0, result.stderr
        process.wait(timeout=5)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)


def test_seaweedfs_readiness_utilise_le_endpoint_http_de_l_image_4_58():
    compose = (ROOT / "lab" / "docker-compose.yml").read_text(encoding="utf-8")
    script = (ROOT / "lab" / "scripts" / "05_start_cti_cmdb.sh").read_text(encoding="utf-8")
    endpoint = "curl -fsS --max-time 3 http://127.0.0.1:9333/cluster/status"
    assert endpoint in compose
    assert "curl -fsS --max-time 3" in script
    assert "http://127.0.0.1:9333/cluster/status" in script
    assert 'grep -q \'"IsLeader":true\' <<<"$seaweed_status"' in script
    assert "weed master.info" not in compose
    assert "weed master.info" not in script


def test_kibana_readiness_attend_dix_minutes_et_diagnostique_le_http():
    script = (ROOT / "lab" / "scripts" / "00_start_stack.sh").read_text(encoding="utf-8")
    assert "for _ in $(seq 1 120); do" in script
    assert 'last_http_code=$(curl -sS --config "$CURL_AUTH" -o "$CURL_BODY" -w' in script
    assert '"$KIBANA_URL/api/status"' in script
    assert 'last_state=$(python3 -c' in script
    assert 'overall.get("level", overall.get("state", ""))' in script
    assert '[ "$last_http_code" = "200" ] && [ "$last_state" = "available" ]' in script
    assert "last HTTP ${last_http_code:-000}" in script
    assert not re.search(r"curl[^\n]*\|[^\n]*python3", script)


def test_opencti_readiness_capture_les_reponses_et_exige_une_activite_recente():
    script = (ROOT / "lab" / "scripts" / "05_start_cti_cmdb.sh").read_text(encoding="utf-8")
    assert "graphql_response=$(curl" in script
    assert 'grep -q \'"version"\' <<<"$graphql_response"' in script
    assert "worker_running=$(compose ps --status running --services opencti-worker" in script
    assert "worker_logs=$(compose logs --no-log-prefix --since=5m --tail=200 opencti-worker" in script
    assert '<<<"$worker_logs"' in script
    assert not re.search(r"curl[^\n]*\|[^\n]*grep", script)
    assert not re.search(r"compose logs[^\n]*\|[^\n]*grep", script)


def test_aucun_secret_reel_dans_les_sources():
    patterns = [
        re.compile(r"mstrl_[A-Za-z0-9_-]{16,}"),
        re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
        re.compile(r"xapp-[A-Za-z0-9-]{10,}"),
    ]
    excluded_dirs = {".git", ".venv", "__pycache__", ".pytest_cache", "results", "state"}
    excluded_files = {".env", ".env.lab", ".env.slack"}
    findings = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or any(part in excluded_dirs for part in path.parts):
            continue
        if path.name in excluded_files or path.suffix in {".pyc", ".lock"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if any(pattern.search(text) for pattern in patterns):
            findings.append(str(path.relative_to(ROOT)))
    assert not findings, f"Potential secrets: {findings}"
