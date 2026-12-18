"""Turns a results directory of run-linux.sh into the tables and charts of BENCHMARKS.md.

python3 benchmarks/report.py target/jmh-<date>                                    # prints the tables, draws the charts
python3 benchmarks/report.py target/jmh-<date> --write BENCHMARKS.md README.md    # also puts the tables into the documents

A document marks a table as <!-- report:NAME --> ... <!-- /report -->, and --write replaces what is between the two.
The charts go to benchmarks/charts, or to the directory given with --charts.
"""

import argparse
import json
import re
import sys
from html import escape
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("results", type=Path)
parser.add_argument("--write", nargs="*", type=Path, default=[], metavar="DOCUMENT")
parser.add_argument("--charts", type=Path, default=Path(__file__).parent / "charts")
arguments = parser.parse_args()
results = arguments.results

SCHEMES = {
    "light": dict(text="#11151a", muted="#56606c", line="#aab4bf", accent="#6a5c97", other="#8a96a3"),
    "dark": dict(text="#f1f3f5", muted="#959fab", line="#3f4a57", accent="#a892f0", other="#667382"),
}
NO_BREAK = " "
NONE = "—"
NS = {"ns/op": 1, "us/op": 1e3, "ms/op": 1e6}


def load(suite):
    path = results / f"{suite}.json"
    if not path.exists():
        return None
    found = {}
    for row in json.loads(path.read_text()):
        metric = row["primaryMetric"]
        unit = NS[metric["scoreUnit"]]
        params = row.get("params", {})
        key = (row["benchmark"].rsplit(".", 1)[1], *(params[name] for name in sorted(params)))
        found[key] = dict(
            time=metric["score"] * unit,
            error=metric["scoreError"] * unit,
            memory=row["secondaryMetrics"]["gc.alloc.rate.norm"]["score"],
        )
    return found


def digits(value):
    return f"{value:,.0f}" if value >= 100 else f"{value:.1f}" if value >= 10 else f"{value:.2f}"


def scaled(values, steps):
    present = [value for value in values if value is not None]
    size, unit = next((step for step in steps if present and max(present) >= step[0]), steps[-1])
    return [NONE if value is None else f"{digits(value / size)} {unit}" for value in values]


def times(values):
    return scaled(values, [(1e6, "ms"), (1e3, "µs"), (1, "ns")])


def millis(values):
    return [NONE if value is None else f"{value / 1e6:.2f} ms" if value < 1e7 else f"{value / 1e6:.1f} ms" for value in values]


def sizes(values):
    return scaled(values, [(1 << 20, "MB"), (1 << 10, "KB"), (1, "B")])


def table(corner, columns, rows):
    lines = [f"| {corner} | {' | '.join(columns)} |", f"| --- |{' ---: |' * len(columns)}"]
    for name, cells in rows:
        lines.append(f"| {name} | {' | '.join(cell.replace(' ', NO_BREAK) for cell in cells)} |")
    return "\n".join(lines)


def chart(name, title, description, panels):
    width, left, right, bar, step = 480, 176, 72, 18, 30
    for scheme, ink in SCHEMES.items():
        y, body = 26, []
        for heading, rows, shown in panels:
            body.append(f'<text x="0" y="{y}" font-size="15" font-weight="600" fill="{ink["text"]}">{escape(heading)}</text>')
            top = y + 14
            longest = max(value for _, value in rows)
            for i, (label, value) in enumerate(rows):
                row = top + i * step
                ours = label.startswith("oauth4s")
                length = max(4, value / longest * (width - left - right))
                weight = ' font-weight="600"' if ours else ""
                body.append(f'<text x="{left - 12}" y="{row + 14}" text-anchor="end" font-size="15"{weight} fill="{ink["text"]}">{escape(label)}</text>')
                body.append(
                    f'<path d="M{left} {row}h{length - 4:.1f}a4 4 0 0 1 4 4v{bar - 8}a4 4 0 0 1 -4 4H{left}z" fill="{ink["accent" if ours else "other"]}"/>'
                )
                body.append(f'<text x="{left + length + 8:.1f}" y="{row + 14}" font-size="15"{weight} fill="{ink["text"]}">{escape(shown[i])}</text>')
            bottom = top + len(rows) * step - (step - bar)
            body.append(f'<path d="M{left} {top - 4}V{bottom + 4}" stroke="{ink["line"]}"/>')
            y = bottom + 46
        height = y - 34
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
            f"font-family=\"'IBM Plex Sans', 'Segoe UI', Helvetica, Arial, sans-serif\">\n"
            f"<title>{escape(title)}</title>\n<desc>{escape(description)}</desc>\n" + "\n".join(body) + "\n</svg>\n"
        )
        arguments.charts.mkdir(parents=True, exist_ok=True)
        (arguments.charts / f"{name}-{scheme}.svg").write_text(svg, encoding="utf8", newline="\n")


sections = {}


def measured(found, key, measure):
    return found[key][measure] if key in found else None


def grid(name, corner, found, rows, columns, time=times):
    for measure, shown in (("time", time), ("memory", sizes)):
        lines = []
        for title, key in rows:
            lines.append((title, shown([measured(found, key(column), measure) for column, _ in columns])))
        sections[f"{name}-{measure}"] = table(corner, [label for _, label in columns], lines)


LIBRARIES = [
    ("oauth4s", "**oauth4s**"),
    ("nimbus", "Nimbus JOSE+JWT"),
    ("jose4j", "jose4j"),
    ("auth0", "auth0 java-jwt"),
    ("jwt-scala", "jwt-scala"),
]
CHARTED = {"oauth4s": "oauth4s", "nimbus": "Nimbus JOSE+JWT", "jose4j": "jose4j", "auth0": "auth0 java-jwt", "jwt-scala": "jwt-scala"}

verify, keyset = load("Verify"), load("KeySet")
if verify:
    combined = dict(verify)
    for (method, library), value in (keyset or {}).items():
        combined[(method, "RS256", library)] = value
    grid(
        "verify",
        "Operation",
        combined,
        [
            ("Verify an RS256 token, 2048-bit key", lambda library: ("verify", "RS256", library)),
            ("Verify an ES256 token, P-256 key", lambda library: ("verify", "ES256", library)),
            ("Read a new key set, then verify an RS256 token", lambda library: ("verifyWithNewKeySet", "RS256", library)),
        ],
        LIBRARIES,
    )
    panels = []
    for algorithm, heading in (("RS256", "Verify an RS256 token"), ("ES256", "Verify an ES256 token")):
        values = [verify[("verify", algorithm, library)]["time"] for library, _ in LIBRARIES]
        panels.append((heading, [(CHARTED[library], value) for (library, _), value in zip(LIBRARIES, values)], times(values)))
    chart("verify", "Verifying a signed token", "Time to verify one token for oauth4s, Nimbus JOSE+JWT, jose4j, auth0 java-jwt and jwt-scala. Shorter bars are better.", panels)

client = load("Client")
OPERATIONS = [("Get a token with client credentials", "clientCredentials"), ("Refresh a token", "refresh")]


def operations(name, columns):
    grid(name, "Operation", client, [(title, lambda stack, op=op: (op, stack)) for title, op in OPERATIONS], columns, millis)


if client:
    operations(
        "clients",
        [
            ("nimbus", "Nimbus OAuth 2.0 SDK"),
            ("sttp-oauth2", "sttp-oauth2"),
            ("oauth4s-try", "**oauth4s**, `Try`"),
            ("oauth4s-cats", "**oauth4s**, cats-effect"),
            ("oauth4s-zio", "**oauth4s**, ZIO"),
        ],
    )
    operations("http", [("oauth4s-cats", "JDK `HttpClient`"), ("oauth4s-cats-http4s", "http4s Ember"), ("oauth4s-cats-sttp", "sttp, `HttpClient` backend")])
    operations(
        "runtimes",
        [("oauth4s-try", "`Try`"), ("oauth4s-cats", "cats-effect"), ("oauth4s-zio", "ZIO"), ("oauth4s-rapid", "rapid"), ("oauth4s-kyo", "Kyo")],
    )
    stacks = [("oauth4s-cats", "oauth4s"), ("nimbus", "Nimbus OAuth 2.0 SDK"), ("sttp-oauth2", "sttp-oauth2")]
    picked = [(label, client[("clientCredentials", stack)]) for stack, label in stacks]
    chart(
        "clients",
        "A token request with client credentials, on cats-effect",
        "Time and memory for oauth4s, the Nimbus OAuth 2.0 SDK and sttp-oauth2. Shorter bars are better.",
        [
            ("Time for one token", [(label, r["time"]) for label, r in picked], times([r["time"] for _, r in picked])),
            ("Memory allocated on the way", [(label, r["memory"]) for label, r in picked], sizes([r["memory"] for _, r in picked])),
        ],
    )

document = load("Document")
if document:
    grid(
        "documents",
        "Document",
        document,
        [
            ("Token response with an ID token", lambda library: (f"tokenResponse{library}",)),
            ("Discovery document of 30 fields", lambda library: (f"discovery{library}",)),
        ],
        [("Oauth4s", "**oauth4s**"), ("Nimbus", "Nimbus OAuth 2.0 SDK"), ("SttpOauth2", "sttp-oauth2")],
    )

codec = load("Codec")
CODECS = [("native", "**Built-in**"), ("circe", "circe"), ("zio-json", "zio-json"), ("jsoniter", "jsoniter-scala")]
DOCUMENTS = [("readToken", "Token header and claims"), ("readTokenResponse", "Token response"), ("readKeySet", "Key set"), ("readDiscovery", "Discovery document")]
if codec:
    for measure, shown in (("time", times), ("memory", sizes)):
        columns = [shown([codec[(method, name)][measure] for name, _ in CODECS]) for method, _ in DOCUMENTS]
        rows = [(label, [column[i] for column in columns]) for i, (_, label) in enumerate(CODECS)]
        sections[f"codecs-{measure}"] = table("Codec", [title for _, title in DOCUMENTS], rows)


def pair(found, ours, theirs):
    shown = [times([found[ours]["time"], found[theirs]["time"]]), sizes([found[ours]["memory"], found[theirs]["memory"]])]
    return [f"{shown[0][i]}, {shown[1][i]}" for i in range(2)]


if verify and client:
    rows = [
        ("Verify an RS256 token", pair(verify, ("verify", "RS256", "oauth4s"), ("verify", "RS256", "nimbus"))),
        ("Verify an ES256 token", pair(verify, ("verify", "ES256", "oauth4s"), ("verify", "ES256", "nimbus"))),
        ("Get a token with client credentials", pair(client, ("clientCredentials", "oauth4s-cats"), ("clientCredentials", "nimbus"))),
    ]
    sections["headline"] = table("Time and memory of one call", ["**oauth4s**", "Nimbus"], rows)


for name, text in sections.items():
    print(f"<!-- report:{name} -->\n\n{text}\n")

for path in sorted(results.glob("*.json")):
    if path.stem in ("ping", "smoke"):
        continue
    rows = [(f"`{' '.join(key)}`", [times([r['time']])[0], times([r['error']])[0], sizes([r['memory']])[0]]) for key, r in load(path.stem).items()]
    print(f"{path.stem}\n\n{table('Benchmark', ['Time', '± 99.9%', 'Memory'], rows)}\n")

MARKER = re.compile(r"(<!-- report:([a-z-]+) -->)(.*?)(<!-- /report -->)", re.S)
for document_path in arguments.write:
    raw = document_path.read_bytes().decode("utf8")
    newline = "\r\n" if "\r\n" in raw else "\n"
    text = raw.replace("\r\n", "\n")
    missing = []

    def filled(match):
        name = match.group(2)
        if name not in sections:
            missing.append(name)
            return match.group(0)
        return f"{match.group(1)}\n\n{sections[name]}\n\n{match.group(4)}"

    text = MARKER.sub(filled, text)
    document_path.write_bytes(text.replace("\n", newline).encode("utf8"))
    if missing:
        print(f"{document_path}: no results for {', '.join(missing)}", file=sys.stderr)
