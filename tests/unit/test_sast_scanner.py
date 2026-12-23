import pytest

from secsentinel.models.finding import ScannerCategory, SeverityLevel
from secsentinel.scanners.sast.engine import SASTEngine


def test_sast_detects_eval_and_exec_rce() -> None:
    """Comprova detecção de chamadas diretas a eval() e exec() (CWE-95)."""
    vulnerable_code = """
def calculate_user_formula(formula: str):
    return eval(formula)

def run_dynamic_plugin(code_str: str):
    exec(code_str)
"""
    engine = SASTEngine()
    findings = engine.scan_code(vulnerable_code, file_path="calc.py")

    assert len(findings) == 2
    assert all(f.category == ScannerCategory.SAST for f in findings)
    assert all(f.severity == SeverityLevel.CRITICAL for f in findings)
    assert all(f.cwe_id == "CWE-95" and f.owasp_category == "A05:2025" for f in findings)
    assert findings[0].line_number == 3
    assert findings[1].line_number == 6


def test_sast_detects_command_injection_and_allows_safe_subprocess() -> None:
    """
    Comprova que:
    - os.system(...) e subprocess.run(..., shell=True) são detectados.
    - subprocess.run(["git", "status"], shell=False) NÃO gera falso positivo!
    """
    code = """
import os
import subprocess

def bad_ping(host: str):
    os.system(f"ping -c 1 {host}")
    subprocess.run(f"nslookup {host}", shell=True)

def good_ping(host: str):
    subprocess.run(["ping", "-c", "1", host], shell=False, check=True)
"""
    engine = SASTEngine()
    findings = engine.scan_code(code, file_path="network.py")

    assert len(findings) == 2
    lines = [f.line_number for f in findings]
    assert lines == [6, 7]
    assert any("SAST-CMD-001" in f.title for f in findings)
    assert any("SAST-CMD-002" in f.title for f in findings)
    assert all(f.cwe_id == "CWE-78" and f.owasp_category == "A05:2025" for f in findings)


def test_sast_detects_sql_injection_via_fstring_and_concat() -> None:
    """
    Comprova detecção de SQL Injection via f-string e concatenação '+',
    ignorando queries parametrizadas seguras.
    """
    code = """
def get_user_unsafe(cursor, username: str):
    cursor.execute(f"SELECT id, email FROM users WHERE username = '{username}'")
    query = "DELETE FROM users WHERE id = " + username
    cursor.execute(query)

def get_user_safe(cursor, username: str):
    cursor.execute("SELECT id, email FROM users WHERE username = :u", {"u": username})
"""
    engine = SASTEngine()
    findings = engine.scan_code(code, file_path="repo.py")

    assert len(findings) == 2
    assert all("SAST-SQLI-001" in f.title for f in findings)
    assert all(f.cwe_id == "CWE-89" and f.owasp_category == "A05:2025" for f in findings)
    assert [f.line_number for f in findings] == [3, 4]


def test_sast_detects_unsafe_deserialization_and_weak_crypto() -> None:
    """Comprova detecção de pickle.loads, yaml.load sem SafeLoader e hashlib.md5."""
    code = """
import hashlib
import pickle
import yaml

def parse_payload(raw_bytes: bytes, yaml_str: str):
    obj = pickle.loads(raw_bytes)
    cfg = yaml.load(yaml_str)
    safe_cfg = yaml.load(yaml_str, Loader=yaml.SafeLoader)
    digest = hashlib.md5(raw_bytes).hexdigest()
    return obj, cfg, safe_cfg, digest
"""
    engine = SASTEngine()
    findings = engine.scan_code(code, file_path="parser.py")

    assert len(findings) == 3
    titles = [f.title for f in findings]
    assert any("SAST-DESER-001" in t for t in titles)
    assert any("SAST-DESER-002" in t for t in titles)
    assert any("SAST-CRYPTO-001" in t for t in titles)
    by_rule = {f.title.split("]")[0]: f for f in findings}
    assert by_rule["[SAST-DESER-001"].cwe_id == "CWE-502"
    assert by_rule["[SAST-DESER-001"].owasp_category == "A08:2025"
    assert by_rule["[SAST-DESER-002"].cwe_id == "CWE-502"
    assert by_rule["[SAST-DESER-002"].owasp_category == "A08:2025"
    assert by_rule["[SAST-CRYPTO-001"].cwe_id == "CWE-328"
    assert by_rule["[SAST-CRYPTO-001"].owasp_category == "A04:2025"


def test_sast_ast_ignores_comments_and_docstrings() -> None:
    """
    Comprova a superioridade da AST sobre Regex:
    Menções a eval(), os.system() ou SELECT dentro de strings comuns/comentários
    NÃO disparam falsos positivos!
    """
    safe_code = '''
# Nunca use eval(user_input) ou os.system("rm -rf /")
"""
Documentação: evite subprocess.run(cmd, shell=True) e pickle.loads(data).
"""
MESSAGE = "A função eval() foi removida por segurança."
'''
    engine = SASTEngine()
    findings = engine.scan_code(safe_code, file_path="docs.py")
    assert findings == []


def test_sast_xss_001_jinja_autoescape_and_markup() -> None:
    """SAST-XSS-001: cobre Environment sem/com autoescape=False e Markup dinâmico vs literal."""
    code = """
import jinja2
from jinja2 import Environment as Env, select_autoescape as sa
from markupsafe import Markup as M
import flask

def bad_views(user_html: str):
    e1 = Env()
    e2 = jinja2.Environment(autoescape=False)
    m1 = M(f"<b>{user_html}</b>")
    m2 = flask.Markup("<div>" + user_html + "</div>")
    m3 = M(user_html)
    m4 = M("<span>{}</span>".format(user_html))
    return e1, e2, m1, m2, m3, m4

def safe_views():
    e1 = Env(autoescape=True)
    e2 = jinja2.Environment(autoescape=sa(["html", "xml"]))
    e3 = jinja2.Environment(autoescape=jinja2.select_autoescape())
    m1 = M("<b>ok</b>")
    m2 = flask.Markup(f"<p>static</p>")
    return e1, e2, e3, m1, m2
"""
    findings = SASTEngine().scan_code(code, file_path="views.py")

    assert len(findings) == 6
    assert [f.line_number for f in findings] == [8, 9, 10, 11, 12, 13]
    for f in findings:
        assert "SAST-XSS-001" in f.title
        assert f.severity == SeverityLevel.HIGH
        assert f.cvss_score == 7.5
        assert f.cwe_id == "CWE-79"
        assert f.owasp_category == "A05:2025"


def test_sast_ssti_001_template_and_render_template_string() -> None:
    """SAST-SSTI-001: detecta Template/render_template_string dinâmicos e ignora literais."""
    code = """
from jinja2 import Template as Tpl
from flask import render_template_string as rts

def bad(name: str):
    t1 = Tpl(f"Hello {name}")
    t2 = Tpl(source=name)
    r1 = rts("<h1>" + name + "</h1>")
    return t1, t2, r1

def safe():
    t = Tpl("<h1>Static</h1>")
    r = rts("<p>OK</p>")
    return t, r
"""
    findings = SASTEngine().scan_code(code, file_path="templates.py")

    assert len(findings) == 3
    assert [f.line_number for f in findings] == [6, 7, 8]
    for f in findings:
        assert "SAST-SSTI-001" in f.title
        assert f.severity == SeverityLevel.CRITICAL
        assert f.cvss_score == 9.1
        assert f.cwe_id == "CWE-1336"
        assert f.owasp_category == "A05:2025"


def test_sast_err_001_swallowed_broad_exceptions() -> None:
    """SAST-ERR-001: detecta except amplo com pass/... sem flagar exceções estreitas/tratadas."""
    code = """
from builtins import Exception as AnyExc

def bad():
    try:
        work()
    except:
        pass
    try:
        work()
    except Exception:
        ...
    try:
        work()
    except (ValueError, BaseException):
        pass
    try:
        work()
    except AnyExc:
        pass

    try:
        work()
    except Exception:
        return None
    try:
        work()
    except Exception:
        continue
    try:
        work()
    except Exception:
        _ = 0
    try:
        work()
    except Exception:
        "ignored"
    E = Exception
    try:
        work()
    except E:
        pass

def safe(logger):
    try:
        work()
    except ValueError:
        pass
    try:
        work()
    except ValueError:
        return None
    try:
        work()
    except OSError:
        ...
    try:
        work()
    except Exception as exc:
        logger.warning("erro: %s", exc)
    try:
        work()
    except Exception as exc:
        logger.error("erro: %s", exc)
        return None
    try:
        work()
    except Exception:
        raise
"""
    findings = SASTEngine().scan_code(code, file_path="errors.py")

    assert len(findings) == 9
    assert [f.line_number for f in findings] == [7, 11, 15, 19, 24, 28, 32, 36, 41]
    for f in findings:
        assert "SAST-ERR-001" in f.title
        assert f.severity == SeverityLevel.MEDIUM
        assert f.cvss_score == 5.3
        assert f.cwe_id == "CWE-755"
        assert f.owasp_category == "A10:2025"


def test_sast_path_001_tarfile_and_zipfile_extraction() -> None:
    """SAST-PATH-001: rastreia handles tarfile/zipfile via atribuição, with e aliases."""
    code = """
import tarfile as tf
from tarfile import data_filter as df
import zipfile
from zipfile import ZipFile

def bad(path: str, dest: str):
    t1 = tf.open(path)
    t1.extractall(dest)
    with tf.open(path) as t2:
        t2.extract("a.txt", dest, filter="fully_trusted")
    z1 = zipfile.ZipFile(path)
    z1.extractall(dest)
    with ZipFile(path) as z2:
        z2.extractall(dest)

def safe(path: str, dest: str):
    with tf.open(path) as t1:
        t1.extractall(dest, filter="data")
    with tf.open(path) as t2:
        t2.extract("a.txt", dest, filter=df)

def unrelated_scope(dest: str):
    t1 = custom_obj()
    t1.extractall(dest)
"""
    findings = SASTEngine().scan_code(code, file_path="archives.py")

    assert len(findings) == 4
    assert [f.line_number for f in findings] == [9, 11, 13, 15]
    for f in findings:
        assert "SAST-PATH-001" in f.title
        assert f.severity == SeverityLevel.HIGH
        assert f.cvss_score == 8.1
        assert f.cwe_id == "CWE-22"
        assert f.owasp_category == "A01:2025"


def test_sast_tls_001_disabled_verification_and_ssl_context() -> None:
    """SAST-TLS-001: detecta verify=False (direto e via cliente/with), unverified ctx e ssl."""
    code = """
import ssl
from ssl import CERT_NONE as NO_VERIFY, _create_unverified_context as unverified
import requests as req
import httpx

async def bad(url: str):
    req.get(url, verify=False)
    httpx.post(url, verify=False)
    c1 = httpx.Client(verify=False)
    with req.Session() as sess:
        sess.put(url, verify=False)
    async with httpx.AsyncClient() as ac:
        await ac.get(url, verify=False)
    ctx1 = unverified()
    ctx2 = ssl.create_default_context()
    ctx2.check_hostname = False
    ctx2.verify_mode = NO_VERIFY
    return c1, ctx1, ctx2

def safe(url: str):
    req.get(url, verify=True)
    with httpx.Client(verify=True) as c:
        c.get(url)
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
"""
    findings = SASTEngine().scan_code(code, file_path="http_client.py")

    assert len(findings) == 8
    assert [f.line_number for f in findings] == [8, 9, 10, 12, 14, 15, 17, 18]
    for f in findings:
        assert "SAST-TLS-001" in f.title
        assert f.severity == SeverityLevel.HIGH
        assert f.cvss_score == 7.4
        assert f.cwe_id == "CWE-295"
        assert f.owasp_category == "A04:2025"


def test_sast_llm_001_taint_propagation_scope_and_kill_set() -> None:
    """SAST-LLM-001: propaga taint de LLMs para sinks (mesmo shell=False) com isolamento."""
    code = """
import os
import subprocess
from subprocess import run
import openai
import anthropic
from google import genai
from langchain_openai import ChatOpenAI
import litellm

async def bad_flows(cursor, prompt: str):
    oai = openai.OpenAI()
    resp = oai.chat.completions.create(model="gpt-4o", messages=[])
    llm_code = resp.choices[0].message.content
    eval(llm_code)

    ant = anthropic.Anthropic()
    msg = ant.messages.create(model="claude-sonnet-4", messages=[])
    cmd = f"echo {msg.content[0].text}"
    os.system(cmd)

    g = genai.Client()
    g_resp = g.models.generate_content(model="gemini-2.5-pro", contents=prompt)
    run(["python", "-c", g_resp.text], shell=False)

    chat = ChatOpenAI()
    sql_part = chat.invoke(prompt)
    query = "SELECT * FROM t WHERE name = '{}'".format(sql_part)
    cursor.execute(query)

    lite = await litellm.acompletion(model="gpt-4o", messages=[])
    exec(lite["choices"][0]["message"]["content"])

def isolated_and_killed(prompt: str):
    llm = openai.OpenAI()
    res = llm.responses.create(model="gpt-4o", input=prompt)
    data = res.output_text
    print(data)
    data = "safe_literal"
    subprocess.run(["echo", data], shell=False)

def clean_after_func(llm_code: str):
    return eval(llm_code)
"""
    findings = SASTEngine().scan_code(code, file_path="agent.py")

    llm_findings = [f for f in findings if "SAST-LLM-001" in f.title]
    assert [f.line_number for f in llm_findings] == [15, 20, 24, 29, 32]
    for f in llm_findings:
        assert f.severity == SeverityLevel.CRITICAL
        assert f.cvss_score == 9.6
        assert f.cwe_id == "CWE-94"
        assert f.owasp_category == "LLM10:2026 / ASI05:2026"

    # eval(llm_code) na linha 15 preserva SAST-EXEC-001 (9.8) além de SAST-LLM-001 (9.6)
    line15 = [f for f in findings if f.line_number == 15]
    assert any("SAST-EXEC-001" in f.title and f.cvss_score == 9.8 for f in line15)
    assert any("SAST-LLM-001" in f.title and f.cvss_score == 9.6 for f in line15)

    # Em clean_after_func (linha 43), llm_code não herda taint de bad_flows -> só SAST-EXEC-001
    line43 = [f for f in findings if f.line_number == 43]
    assert len(line43) == 1
    assert "SAST-EXEC-001" in line43[0].title


def test_sast_hardened_nosec_ignores_strings_and_supports_scoping(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Hardening RT-10 no SAST: ignora # nosec em strings, respeita escopo e loga auditoria."""
    code = '''
import requests

def check(url: str):
    eval("1 # nosec")
    requests.get(url, verify=False)  # nosec: SAST-ERR-001
    requests.get(url, verify=False)  # nosec: SAST-ERR-001, SAST-TLS-001
    eval("2")  # secsentinel:ignore
    try:
        work()
    except Exception:  # nosec: SAST-ERR-001
        pass
    msg = """
    # nosec
    """
    return msg
'''
    with caplog.at_level("INFO", logger="secsentinel.scanners.sast.engine"):
        findings = SASTEngine().scan_code(code, file_path="supp.py")

    assert [f.line_number for f in findings] == [5, 6]
    assert "Suppressed SAST finding rule_id=SAST-TLS-001" in caplog.text
    assert "Suppressed SAST finding rule_id=SAST-EXEC-001" in caplog.text
    assert "Suppressed SAST finding rule_id=SAST-ERR-001" in caplog.text


def test_rt_p3_01_07_nosec_fail_closed_and_prose_rejection() -> None:
    """RT-P3-01 / RT-P3-07: rejeita prosa, typos, IDs não mapeados e suporta 9+ espaços."""
    code = """
import hashlib
import requests

def check(url: str, data: bytes):
    eval("1")  # see nosec policy
    eval("2")  # nosec: reason only
    hashlib.md5(data)  # nosec: SAST-CRPTO-001
    eval("3")  # nosec: B307
    eval("4")  # nosec           SAST-EXEC-001
    requests.get(url, verify=False)  # nosec: SAST-TLS-001 -- legacy endpoint
    eval("5")  # nosec:
"""
    findings = SASTEngine().scan_code(code, file_path="fail_closed.py")

    assert [f.line_number for f in findings] == [6, 7, 8, 9]


def test_rt_p3_02_ssti_from_string_env_module_and_kwargs() -> None:
    """RT-P3-02: cobre jinja2.environment.Template, env.from_string e **kwargs condicional."""
    code = """
from jinja2 import Environment
from jinja2.environment import Template as EnvTpl
from flask import render_template_string

def bad(user_tpl: str, ctx: dict):
    env = Environment(autoescape=True)
    env.from_string(user_tpl)
    EnvTpl(user_tpl)
    render_template_string(**ctx)

def safe(ctx: dict):
    render_template_string("hello {{ x }}", **ctx)
    env = Environment(autoescape=True)
    env.from_string("hello {{ x }}")
"""
    findings = SASTEngine().scan_code(code, file_path="ssti_adv.py")

    assert [f.line_number for f in findings] == [8, 9, 10]
    assert all("SAST-SSTI-001" in f.title for f in findings)


def test_rt_p3_03_tls_falsy_verify_tuple_unpack_api_and_stream() -> None:
    """RT-P3-03: verify falsy, const local, tuple unpack, VerifyMode, requests.api e stream."""
    code = """
import ssl
import requests
import requests.api
import httpx

def bad(url: str, cond: bool):
    flag = False
    requests.get(url, verify=0)
    requests.get(url, verify=None)
    requests.get(url, verify="")
    requests.get(url, verify=not True)
    requests.get(url, verify=flag)
    requests.api.post(url, verify=False)
    with httpx.stream("GET", url, verify=False):
        pass
    s = requests.Session()
    s.verify = False
    s2 = s
    s2.get(url, verify=0)
    c = httpx.Client()
    c.stream("GET", url, verify=False)
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.VerifyMode.CERT_NONE

    safe_flag = True
    if cond:
        safe_flag = False
    requests.get(url, verify=safe_flag)

def safe(url: str):
    requests.get(url, verify="/etc/ssl/certs/ca.pem")
    requests.get(url, verify=True)
"""
    findings = SASTEngine().scan_code(code, file_path="tls_adv.py")

    assert [f.line_number for f in findings] == [9, 10, 11, 12, 13, 14, 15, 18, 20, 22, 24, 24]
    assert all("SAST-TLS-001" in f.title for f in findings)


def test_rt_p3_04_path_openers_unbound_and_shutil_unpack() -> None:
    """RT-P3-04: cobre gzopen/bz2open/xzopen/taropen, chamadas unbound e shutil.unpack_archive."""
    code = """
import shutil
import tarfile
from tarfile import TarFile
from zipfile import ZipFile

def bad(path: str, dest: str, tf, zf):
    t = TarFile.gzopen(path)
    t.extractall(dest)
    TarFile.extractall(tf, dest)
    ZipFile.extractall(zf, dest)
    ZipFile.extract(zf, "a.txt", dest)
    shutil.unpack_archive(path, dest)

def safe(path: str, dest: str, tf):
    TarFile.extractall(tf, dest, filter="data")
    shutil.unpack_archive(path, dest, filter="data")
    shutil.unpack_archive("static.tar.gz", dest)
"""
    findings = SASTEngine().scan_code(code, file_path="path_adv.py")

    assert [f.line_number for f in findings] == [9, 10, 11, 12, 13]
    assert all("SAST-PATH-001" in f.title for f in findings)


def test_rt_p3_08_xss_env_module_lambda_select_autoescape_and_markup_kw() -> None:
    """RT-P3-08: cobre jinja2.environment.Environment, .autoescape=, lambda e base= em Markup."""
    code = """
from jinja2 import select_autoescape
from jinja2.environment import Environment
from markupsafe import Markup

def bad(user_html: str):
    e1 = Environment(autoescape=lambda _n: False)
    e2 = Environment(autoescape=select_autoescape([]))
    e3 = Environment(autoescape=select_autoescape(default=False))
    e4 = Environment(autoescape=select_autoescape(default_for_string=0))
    e5 = Environment(autoescape=True)
    e5.autoescape = False
    m1 = Markup(base=user_html)
    return e1, e2, e3, e4, e5, m1

def safe():
    e1 = Environment(autoescape=lambda n: n.endswith(".html"))
    e2 = Environment(autoescape=select_autoescape(["html", "xml"]))
    m1 = Markup(base="<b>safe</b>")
    return e1, e2, m1
"""
    findings = SASTEngine().scan_code(code, file_path="xss_adv.py")

    assert [f.line_number for f in findings] == [7, 8, 9, 10, 12, 13]
    assert all("SAST-XSS-001" in f.title for f in findings)


def test_rt_p3_09_10_llm_taint_advanced_class_self_and_fp_guards() -> None:
    """RT-P3-09 / RT-P3-10: json, dict, append, LCEL, beta, self_types, star e FP guards."""
    code = """
import json
import sqlite3
import subprocess
import requests
from openai import *
from langchain_openai import ChatOpenAI

class Agent:
    def __init__(self):
        self.client = OpenAI()

    def run(self, prompt: str, cursor, task, url: str):
        resp = self.client.beta.chat.completions.create(model="gpt-4o", messages=[])
        raw = resp.choices[0].message.content
        parsed = json.loads(raw)
        eval(parsed["code"])

        as_json = resp.json()
        eval(as_json["cmd"])

        payload = {"cmd": raw}
        subprocess.run(["sh", "-c", payload["cmd"]], shell=False)

        items = []
        items.append(raw)
        subprocess.run(items, shell=False)

        chain = prompt | ChatOpenAI()
        out = chain.invoke(prompt)
        exec(out)

        # FP guards (RT-P3-10): query parametrizada, receptor não-SQL e .json() HTTP comum
        cursor.execute("SELECT * FROM users WHERE note = ?", (raw,))
        task.execute(raw)
        http_data = requests.get(url).json()
        eval(http_data["x"])

        # SQL positivo via verbo em args[0] mesmo sem nome cursor
        runner = custom_runner()
        runner.execute(f"SELECT * FROM users WHERE name = '{raw}'")

        # SQL positivo com db rastreado
        conn = sqlite3.connect(":memory:")
        conn.execute(raw)
"""
    findings = SASTEngine().scan_code(code, file_path="llm_adv.py")
    llm_lines = [f.line_number for f in findings if "SAST-LLM-001" in f.title]
    assert llm_lines == [17, 20, 23, 27, 31, 41, 45]


def test_rt_p3_11_star_import_named_expr_tuple_unpack_and_redos_sql() -> None:
    """Testa star-import allowlist, walrus (:=), tuple unpack e SQL O(N) anti-ReDoS."""
    import time

    code = """
from tarfile import *
import requests
from openai import OpenAI

def flow(path: str, dest: str, url: str):
    if (tf := open(path)):
        tf.extractall(dest)
    s, llm = requests.Session(), OpenAI()
    s.get(url, verify=False)
    eval(llm.responses.create(model="gpt-4o", input="hi").output_text)
"""
    findings = SASTEngine().scan_code(code, file_path="helpers.py")
    rules = {f.title.split("]")[0] for f in findings}
    assert "[SAST-PATH-001" in rules
    assert "[SAST-TLS-001" in rules
    assert "[SAST-LLM-001" in rules

    # RT-P3-13: SQL gigante sem FROM não deve sofrer backtracking
    adversarial = 'q = "SELECT " + ("a " * 20_000) + user_input\n'
    start = time.perf_counter()
    SASTEngine().scan_code(adversarial, file_path="redos_sql.py")
    elapsed_ms = (time.perf_counter() - start) * 1000
    assert elapsed_ms < 250.0
