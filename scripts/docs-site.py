#!/usr/bin/env python3
"""mdBook preprocessor for the teisync docs site (book.toml; docs/SUMMARY.md lists the pages).

Standard library only. For every chapter it:

1. Generates the reference pages from the files they describe, so they can't drift: `<!-- teisync:openapi -->`
   becomes the HTTP API from docs/openapi.json, `<!-- teisync:openapi-schemas -->` its schemas, and
   `<!-- teisync:config -->` every key of deploy/teisync.example.toml with its comments.
2. Points relative links that leave the book at the file on GitHub. The pages are the repository's own Markdown,
   which links to files such as ../deploy/teisync.example.toml, or to research notes that aren't chapters. Links
   between chapters, and to files mdBook copies into the site (docs/openapi.json), stay relative.

mdBook runs it as `python3 scripts/docs-site.py` (book.toml); `supports <renderer>` answers yes for html only.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import sys

REPO_URL = "https://github.com/teispace/teisync"
BRANCH = "main"
API_PAGE = "http-api.md"
SCHEMAS_PAGE = "http-api-schemas.md"

LINK = re.compile(r"(\]\()([^)\s]+)((?:\s+\"[^\"]*\")?\))")
REF_DEF = re.compile(r"^(\s{0,3}\[[^\]]+\]:\s+)(\S+)(.*)$")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


# Links ---------------------------------------------------------------------------------------------------------------


class Links:
    """Rewrites a chapter's relative links that point outside the book to the file on GitHub."""

    def __init__(self, root: str, src: str, chapters: set[str]):
        self.root = root
        self.src = src
        self.chapters = chapters

    def target(self, chapter: str, link: str) -> str:
        if link.startswith(("#", "/")) or SCHEME.match(link):
            return link
        path, hash_, fragment = link.partition("#")
        if not path:
            return link
        inside = posixpath.normpath(posixpath.join(posixpath.dirname(chapter), path))
        repo_path = posixpath.normpath(posixpath.join(self.src, inside))
        if repo_path.startswith("../"):
            return link
        on_disk = os.path.join(self.root, repo_path)
        if not os.path.exists(on_disk):
            return link  # a page of the built site (api/…), or a broken link: the link check says which
        leaves_book = (
            inside.startswith("../")
            or os.path.isdir(on_disk)
            or (inside.endswith(".md") and inside not in self.chapters)
        )
        if not leaves_book:
            return link
        kind = "tree" if os.path.isdir(on_disk) else "blob"
        return f"{REPO_URL}/{kind}/{BRANCH}/{repo_path}" + (hash_ + fragment if hash_ else "")

    def rewrite(self, chapter: str, text: str) -> str:
        out = []
        fence = None
        for line in text.split("\n"):
            marker = line.lstrip()[:3]
            if marker in ("```", "~~~"):
                if fence is None:
                    fence = marker
                elif marker == fence:
                    fence = None
                out.append(line)
                continue
            if fence is None:
                line = LINK.sub(lambda m: m.group(1) + self.target(chapter, m.group(2)) + m.group(3), line)
                line = REF_DEF.sub(lambda m: m.group(1) + self.target(chapter, m.group(2)) + m.group(3), line)
            out.append(line)
        return "\n".join(out)


# OpenAPI -------------------------------------------------------------------------------------------------------------


CODE_SPAN = re.compile(r"(`+[^`]*`+)")


def prose(text: str | None) -> str:
    """Comment or description text as Markdown: angle brackets outside code spans are text, not HTML tags."""
    parts = CODE_SPAN.split(text or "")
    return "".join(p if i % 2 else p.replace("<", "&lt;").replace(">", "&gt;") for i, p in enumerate(parts))


def cell(text: str | None) -> str:
    """Text for one cell of a Markdown table: one line, pipes escaped."""
    return prose(" ".join((text or "").split())).replace("|", "\\|")


def anchor(name: str) -> str:
    return "schema-" + re.sub(r"[^A-Za-z0-9_-]", "-", name)


class OpenApi:
    def __init__(self, doc: dict):
        self.doc = doc
        self.components = doc.get("components", {})

    @staticmethod
    def ref_name(ref: str) -> str:
        return ref.rsplit("/", 1)[-1]

    def schema_link(self, name: str, here: str) -> str:
        page = "" if here == SCHEMAS_PAGE else SCHEMAS_PAGE
        return f"[`{name}`]({page}#{anchor(name)})"

    def type_of(self, schema: dict | None, here: str) -> str:
        if not schema:
            return "any"
        if "$ref" in schema:
            return self.schema_link(self.ref_name(schema["$ref"]), here)
        for key, joiner in (("oneOf", " or "), ("anyOf", " or "), ("allOf", " and ")):
            if key in schema:
                return joiner.join(self.type_of(s, here) for s in schema[key])
        if "const" in schema:
            return f"`{json.dumps(schema['const'])}`"
        if "enum" in schema:
            return " \\| ".join(f"`{json.dumps(v)}`" for v in schema["enum"])
        kind = schema.get("type", "object")
        parts = []
        for k in kind if isinstance(kind, list) else [kind]:
            if k == "array":
                parts.append("array of " + self.type_of(schema.get("items"), here))
            elif k == "object" and isinstance(schema.get("additionalProperties"), dict) and not schema.get("properties"):
                parts.append("map of " + self.type_of(schema["additionalProperties"], here))
            else:
                fmt = schema.get("format") if k != "null" else None
                parts.append(f"{k} ({fmt})" if fmt else str(k))
        return " or ".join(parts)

    def response(self, resp: dict) -> dict:
        if "$ref" in resp:
            return self.components.get("responses", {}).get(self.ref_name(resp["$ref"]), {})
        return resp

    def body_type(self, content: dict | None, here: str) -> str:
        if not content:
            return ""
        return "; ".join(f"`{media}`: {self.type_of(c.get('schema'), here)}" for media, c in content.items())

    def operations(self) -> str:
        info = self.doc.get("info", {})
        out = [prose(info.get("description", "")), ""]
        schemes = self.components.get("securitySchemes", {})
        if schemes:
            out += ["## Credentials", ""]
            for name, s in schemes.items():
                out.append(f"- **`{name}`** ({s.get('scheme', s.get('type', ''))}): {cell(s.get('description'))}")
            out.append("")
        by_tag: dict[str, list[tuple[str, str, dict]]] = {}
        for path, item in self.doc.get("paths", {}).items():
            for method, op in item.items():
                if method in ("get", "put", "post", "delete", "patch", "head", "options"):
                    for tag in op.get("tags", ["other"]):
                        by_tag.setdefault(tag, []).append((path, method, op))
        tags = [t["name"] for t in self.doc.get("tags", [])]
        tags += [t for t in by_tag if t not in tags]
        descriptions = {t["name"]: t.get("description", "") for t in self.doc.get("tags", [])}
        out += ["## Routes by area", ""]
        out += [f"- [{tag}](#{tag}) ({len(by_tag[tag])})" for tag in tags if tag in by_tag]
        out.append("")
        for tag in tags:
            if tag not in by_tag:
                continue
            out += [f'<a id="{tag}"></a>', "", f"## {tag}", ""]
            if descriptions.get(tag):
                out += [prose(descriptions[tag]), ""]
            for path, method, op in by_tag[tag]:
                out += self.operation(path, method, op)
        return "\n".join(out)

    def operation(self, path: str, method: str, op: dict) -> list[str]:
        here = API_PAGE
        out = [f'<a id="{op["operationId"]}"></a>', ""] if op.get("operationId") else []
        out += [f"### `{method.upper()} {path}`", ""]
        if op.get("summary"):
            out += [f"**{prose(op['summary'])}**", ""]
        if op.get("deprecated"):
            out += ["*Deprecated.*", ""]
        if op.get("description"):
            out += [prose(op["description"]), ""]
        security = op.get("security")
        if security is not None:
            names = sorted({name for req in security for name in req}) or ["none"]
            out += ["Credentials: " + ", ".join(f"`{n}`" for n in names), ""]
        params = op.get("parameters", [])
        if params:
            out += ["| Parameter | In | Type | Required | Description |", "|---|---|---|---|---|"]
            for p in params:
                out.append(
                    f"| `{p.get('name')}` | {p.get('in')} | {self.type_of(p.get('schema'), here)} | "
                    f"{'yes' if p.get('required') else 'no'} | {cell(p.get('description'))} |"
                )
            out.append("")
        body = op.get("requestBody")
        if body:
            required = " (required)" if body.get("required") else ""
            out += [f"Request body{required}: {self.body_type(body.get('content'), here)}", ""]
            if body.get("description"):
                out += [prose(body["description"]), ""]
        responses = op.get("responses", {})
        if responses:
            out += ["| Status | Meaning | Body |", "|---|---|---|"]
            for status, resp in responses.items():
                r = self.response(resp)
                out.append(f"| {status} | {cell(r.get('description'))} | {self.body_type(r.get('content'), here)} |")
            out.append("")
        return out

    def schemas(self) -> str:
        here = SCHEMAS_PAGE
        out = []
        for name, schema in sorted(self.components.get("schemas", {}).items(), key=lambda kv: kv[0].lower()):
            out += [f'<a id="{anchor(name)}"></a>', "", f"### {name}", ""]
            if schema.get("description"):
                out += [prose(schema["description"]), ""]
            props = schema.get("properties")
            if props:
                required = set(schema.get("required", []))
                out += ["| Field | Type | Required | Description |", "|---|---|---|---|"]
                for prop, p in props.items():
                    out.append(
                        f"| `{prop}` | {self.type_of(p, here)} | {'yes' if prop in required else 'no'} | "
                        f"{cell(p.get('description'))} |"
                    )
                out.append("")
            else:
                out += [f"Type: {self.type_of(schema, here)}", ""]
        return "\n".join(out)


# Configuration -------------------------------------------------------------------------------------------------------

SECTION = re.compile(r"^#?\s*(\[\[?[A-Za-z0-9_.]+\]\]?)\s*(?:#.*)?$")
KEY = re.compile(r"^#?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
CONTINUATION = re.compile(r"^#\s+#\s?(.*)$")


def split_value(rest: str) -> tuple[str, str]:
    """A TOML value on one line, and the comment after it."""
    depth, quote, i = 0, None, 0
    while i < len(rest):
        c = rest[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        elif c == "#" and depth == 0:
            return rest[:i].strip(), rest[i + 1 :].strip()
        i += 1
    return rest.strip(), ""


def config_reference(text: str) -> str:
    """Every section and key of the example configuration, set or commented out, with the comments about it."""
    sections: list[dict] = [{"name": "", "notes": [], "keys": []}]
    comments: list[str] = []
    last_key = None
    for raw in text.split("\n"):
        line = raw.strip()
        if not line:
            comments, last_key = [], None
            continue
        cont = CONTINUATION.match(line)
        if cont and last_key is not None:
            last_key["notes"].append(cont.group(1))
            continue
        sec = SECTION.match(line)
        if sec:
            sections.append({"name": sec.group(1), "notes": comments, "keys": []})
            comments, last_key = [], None
            continue
        key = KEY.match(line)
        if key:
            value, comment = split_value(key.group(2))
            last_key = {
                "key": key.group(1),
                "value": value,
                "set": not line.startswith("#"),
                "notes": comments + ([comment] if comment else []),
            }
            sections[-1]["keys"].append(last_key)
            comments = []
            continue
        if line.startswith("#"):
            comments.append(line[1:].strip())
            last_key = None
    out = []
    for s in sections:
        if not s["keys"] and not s["notes"]:
            continue
        out += [f"### `{s['name']}`" if s["name"] else "### Top level", ""]
        if s["notes"]:
            out += [prose(" ".join(s["notes"])), ""]
        if s["keys"]:
            out += ["| Key | In the example | Notes |", "|---|---|---|"]
            for k in s["keys"]:
                value = cell(f"`{k['value']}`") if k["value"] else ""
                shown = value if k["set"] else f"{value} (commented out)"
                out.append(f"| `{k['key']}` | {shown} | {cell(' '.join(k['notes']))} |")
            out.append("")
    return "\n".join(out)


# mdBook --------------------------------------------------------------------------------------------------------------


def chapters(items: list) -> list[dict]:
    out = []
    for item in items:
        ch = item.get("Chapter") if isinstance(item, dict) else None
        if ch:
            out.append(ch)
            out += chapters(ch.get("sub_items", []))
    return out


def generated(root: str) -> dict[str, str]:
    with open(os.path.join(root, "docs", "openapi.json"), encoding="utf-8") as f:
        api = OpenApi(json.load(f))
    with open(os.path.join(root, "deploy", "teisync.example.toml"), encoding="utf-8") as f:
        config = config_reference(f.read())
    return {
        "<!-- teisync:openapi -->": api.operations(),
        "<!-- teisync:openapi-schemas -->": api.schemas(),
        "<!-- teisync:config -->": config,
    }


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "supports":
        return 0 if sys.argv[2:3] == ["html"] else 1
    context, book = json.load(sys.stdin)
    root = context["root"]
    src = context["config"]["book"].get("src", "src")
    items = book.get("items", book.get("sections", []))
    all_chapters = [c for c in chapters(items) if c.get("path")]
    links = Links(root, src, {c["path"] for c in all_chapters})
    pages = generated(root)
    for ch in all_chapters:
        content = ch["content"]
        for marker, text in pages.items():
            content = content.replace(marker, text)
        ch["content"] = links.rewrite(ch["path"], content)
    json.dump(book, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
