"""Static checks of the console's JavaScript: it parses, and every name it uses is defined.

A misplaced edit can leave a reference to a variable that only exists in another
function. The page still loads, and the error only shows when that view renders.
This walks the syntax tree and reports any identifier that is not declared in an
enclosing scope and is not a browser global. Needs `pip install esprima`
(skipped otherwise).
"""
import re
from pathlib import Path

import pytest

esprima = pytest.importorskip("esprima")

UI = Path(__file__).resolve().parent.parent / "monitor" / "ui"
BROWSER_GLOBALS = set("""
window document console fetch setTimeout clearTimeout setInterval clearInterval Date Math JSON Number String
Boolean Array Object Set Map WeakMap Promise Error TypeError encodeURIComponent decodeURIComponent localStorage
sessionStorage location navigator TextDecoder TextEncoder FormData Notification URL URLSearchParams Blob Intl
isNaN isFinite parseInt parseFloat undefined NaN Infinity requestAnimationFrame history alert confirm prompt
AbortController RegExp Symbol structuredClone performance CSS HTMLElement Event CustomEvent KeyboardEvent
getComputedStyle arguments globalThis self queueMicrotask Uint8Array crypto Response Headers matchMedia
ResizeObserver IntersectionObserver MutationObserver
""".split())

FUNCTIONS = ("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression")


def _pattern_names(node, out):
    if node is None:
        return
    t = node.get("type")
    if t == "Identifier":
        out.add(node["name"])
    elif t == "ObjectPattern":
        for p in node["properties"]:
            _pattern_names(p.get("value") if p["type"] == "Property" else p.get("argument"), out)
    elif t == "ArrayPattern":
        for e in node["elements"]:
            _pattern_names(e, out)
    elif t == "AssignmentPattern":
        _pattern_names(node["left"], out)
    elif t == "RestElement":
        _pattern_names(node["argument"], out)


def _declared(body_node) -> set:
    """Names declared anywhere inside this function/program body, not inside nested functions."""
    out = set()

    def walk(n):
        if isinstance(n, list):
            for x in n:
                walk(x)
            return
        if not isinstance(n, dict):
            return
        t = n.get("type")
        if t == "VariableDeclarator":
            _pattern_names(n["id"], out)
        elif t in ("FunctionDeclaration", "ClassDeclaration") and n.get("id"):
            out.add(n["id"]["name"])
        elif t == "CatchClause":
            _pattern_names(n.get("param"), out)
        if t in FUNCTIONS and n is not body_node:
            return  # its own scope
        for k, v in n.items():
            if k != "type":
                walk(v)

    walk(body_node)
    return out


def undefined_names(source: str) -> list[str]:
    tree = esprima.parseScript(source, {"loc": True}).toDict()
    problems = []

    def visit(n, scopes, parent=None, key=None):
        if isinstance(n, list):
            for x in n:
                visit(x, scopes, parent, key)
            return
        if not isinstance(n, dict):
            return
        t = n.get("type")
        if t in FUNCTIONS:
            names = set()
            for p in n["params"]:
                _pattern_names(p, names)
            if t == "FunctionExpression" and n.get("id"):
                names.add(n["id"]["name"])
            inner = scopes + [names | _declared(n)]
            visit(n["params"], inner, n, "params")
            visit(n["body"], inner, n, "body")
            return
        if t == "Identifier":
            skip = ((parent or {}).get("type") == "MemberExpression" and key == "property" and not parent["computed"]) \
                or ((parent or {}).get("type") in ("Property", "MethodDefinition") and key == "key"
                    and not parent.get("computed")) \
                or ((parent or {}).get("type") in ("LabeledStatement", "BreakStatement", "ContinueStatement"))
            if not skip and n["name"] not in BROWSER_GLOBALS and not any(n["name"] in s for s in scopes):
                problems.append(f"line {n['loc']['start']['line']}: {n['name']}")
            return
        for k, v in n.items():
            if k in ("type", "loc"):
                continue
            if t == "Property" and n.get("shorthand") and k == "key":
                continue  # {a}: the value is the reference
            visit(v, scopes, n, k)

    visit(tree, [_declared(tree)])
    return problems


def _source(name: str) -> str:
    text = (UI / name).read_text(encoding="utf-8")
    # esprima predates ?? and ?.: rewrite them to operators with the same scoping
    text = text.replace("??", "||")
    return re.sub(r"\?\.(?=[A-Za-z_(\[])", ".", text)


def test_checker_finds_undefined_names():
    assert undefined_names("function f(a) { return a + b; }") == ["line 1: b"]
    assert undefined_names("const o = {x: 1}; function g({y}) { return o.x + y; }") == []
    assert undefined_names("function h() { return scanId; } function k(scanId) { return scanId; }") == ["line 1: scanId"]


def test_app_js_parses_and_uses_only_defined_names():
    assert undefined_names(_source("app.js")) == []
