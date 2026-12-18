"""Static guarantees about the desktop UI's source (no toolkit needed), in the spirit of the other code-base tests."""
from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
GUI = ROOT / "src" / "aletheia" / "gui"

from aletheia.gui.strings import EL, EN  # noqa: E402
from aletheia.models import IndicatorType  # noqa: E402

FORBIDDEN = {
    # clickable links, web content, remote or decoded images, process spawning, dynamic code
    "LinkButton", "set_markup", "WebKit", "WebKit2", "show_uri", "show_uri_full", "UriLauncher", "launch_default_for_uri",
    "Picture", "Pixbuf", "GdkPixbuf", "Texture", "new_from_file", "new_from_pixbuf", "set_from_file",
    "subprocess", "system", "popen", "eval", "exec", "pickle", "marshal",
}
MUTATIONS = {"add_evidence", "add_evidence_file", "save_analysis", "record_observations", "delete_case", "log",
             "export_bundle", "capture_url", "index_evidence"}


def parse(name: str) -> ast.Module:
    return ast.parse((GUI / name).read_text(encoding="utf-8"), filename=name)


def names_in(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            found.add(node.attr)
        elif isinstance(node, ast.Name):
            found.add(node.id)
        elif isinstance(node, ast.alias):
            found.add(node.name.split(".")[0])
    return found


def import_roots(tree: ast.AST) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots.add(node.module.split(".")[0])
    return roots


class GuiInvariantTests(unittest.TestCase):
    def test_nothing_forbidden_appears_in_the_gui_package(self):
        for path in sorted(GUI.glob("*.py")):
            self.assertEqual(names_in(parse(path.name)) & FORBIDDEN, set(), path.name)

    def test_markup_is_never_switched_on(self):
        for path in sorted(GUI.glob("*.py")):
            for node in ast.walk(parse(path.name)):
                if isinstance(node, ast.keyword) and node.arg == "use_markup":
                    self.assertFalse(isinstance(node.value, ast.Constant) and node.value.value is True, path.name)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "set_use_markup":
                    arg = node.args[0] if node.args else None
                    self.assertTrue(isinstance(arg, ast.Constant) and arg.value is False, path.name)

    def test_data_bearing_widgets_are_built_only_by_the_cleaning_helpers(self):
        allowed = {"Adw.ActionRow": {"plain_row"}, "Adw.ExpanderRow": {"plain_expander"}, "Adw.Toast": {"make_toast"}}
        tree = parse("app.py")

        def dotted(node):
            return f"{node.value.id}.{node.attr}" if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) else ""

        calls = []

        class Visitor(ast.NodeVisitor):
            def __init__(self):
                self.stack = []

            def visit_FunctionDef(self, node):
                self.stack.append(node.name)
                self.generic_visit(node)
                self.stack.pop()

            def visit_Call(self, node):
                name = dotted(node.func) or (dotted(node.func.value) if isinstance(node.func, ast.Attribute) else "")
                if name in allowed:
                    calls.append((name, self.stack[-1] if self.stack else "<module>"))
                self.generic_visit(node)

        Visitor().visit(tree)
        self.assertTrue(calls)
        for name, owner in calls:
            self.assertIn(owner, allowed[name], f"{name} created in {owner}")

    def test_only_app_py_imports_the_toolkit_and_the_rest_is_stdlib(self):
        stdlib = set(sys.stdlib_module_names) | {"aletheia"}
        for path in sorted(GUI.glob("*.py")):
            roots = import_roots(parse(path.name))
            extra = {"gi"} if path.name == "app.py" else set()
            self.assertLessEqual(roots, stdlib | extra, path.name)
        self.assertIn("gi", import_roots(parse("app.py")))

    def test_every_write_goes_through_the_cli_contract(self):
        used = {n.attr for n in ast.walk(parse("service.py")) if isinstance(n, ast.Attribute)}
        used |= {n.id for n in ast.walk(parse("service.py")) if isinstance(n, ast.Name)}
        self.assertEqual(used & MUTATIONS, set())

    def test_the_two_policy_switches_are_set_in_exactly_one_place_each(self):
        source = (GUI / "app.py").read_text(encoding="utf-8")
        self.assertEqual(source.count("confirmed=True"), 1)  # after the "Contact this server?" dialog says go
        self.assertEqual(source.count("accepted_aup=True"), 1)  # after the policy switch is on

    def test_every_string_key_used_by_the_ui_exists_in_both_languages(self):
        import re
        prefixes = ("app|menu|common|error|privacy|cases|newcase|tab|add|verify|ov|badge|ev|triage|ind|links|exp|addtext|added|"
                    "file|ig|capture|domain")
        looks_like_key = re.compile(rf"^(?:{prefixes})\.[a-z_.]+$")
        actions = {"app.privacy", "app.aup", "app.about", "app.quit"}  # GAction names, not strings
        used = {n.value for n in ast.walk(parse("app.py"))
                if isinstance(n, ast.Constant) and isinstance(n.value, str) and looks_like_key.match(n.value)} - actions
        for key in ("tab.overview", "add.menu", "verify.ok", "capture.confirm.heading", "exp.leak.heading"):
            self.assertIn(key, used)
        self.assertEqual({k for k in used if k not in EN}, set())
        self.assertEqual({k for k in used if k not in EL}, set())
        self.assertEqual({f"type.{t.value}" for t in IndicatorType} - set(EN), set())  # built dynamically from the type

    def test_the_stylesheet_ships_and_uses_only_named_colours(self):
        import re
        css = (GUI / "style.css").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"#[0-9a-fA-F]{3,8}\b", css), [])


if __name__ == "__main__":
    unittest.main()
