#!/usr/bin/env python
"""Refuse the commit that puts a File Geodatabase, a shapefile missing its .prj, or a drive letter into git.

The failure this guards is one careless line:

    git add data/

Inside parcels.gdb are 340 files and the largest is 411 kB. Every one of them
clears pre-commit's check-added-large-files at its 500 kB per-file default, so
140 MB of unmergeable binary lands on main and the clone takes eleven minutes a
year later. Three commits earlier somebody staged roads.shp, roads.shx and
roads.dbf but not roads.prj, so every checkout of that shapefile has no CRS and
lands wherever the reader guesses.

check-added-large-files is healthy, maintained and simply the wrong shape for
GIS. It measures one file at a time and has no concept of a directory that is
one dataset, or of a sidecar file set that is only valid complete. This tool
adds those two shapes and nothing else. Credential scanning stays with gitleaks
and detect-secrets, which do it properly.

It also reads scripts and CIM documents for paths that exist on one machine
only: a drive letter, a UNC share, a per-user connection folder, a toolbox in
the ArcGIS install tree, and every input path inside a serialized field map.

    python gdbfence.py --self-test
    python gdbfence.py --staged
    python gdbfence.py data/ layers/
    python gdbfence.py --install --apply

Exit codes: 0 clean, 1 findings, 2 a git step, an install step or a flag value failed,
64 usage error.
"""

from __future__ import print_function

import argparse
import fnmatch
import io
import os
import tokenize
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

# =============================================================================
# CONFIGURATION. Deliberately not flags. Change here, not at the call site.
# =============================================================================

# A dataset over this many bytes is reported. This is the SUM over a .gdb
# directory or a shapefile sidecar set, not a per-file figure. 10 MB is roughly
# where a clone starts to hurt everyone who ever clones.
DEFAULT_MAX_DATASET_SIZE = 10 * 1000 * 1000

# pre-commit's check-added-large-files default, in bytes: --maxkb=500 with a
# 1024 byte kb. Carried here only so the report can state, in numbers, what the
# existing tool was measuring while the dataset sailed past it.
PER_FILE_LIMIT = 500 * 1024

# Directory suffixes that make everything beneath them one dataset. A File
# Geodatabase is a directory of hundreds of .gdbtable and .freelist files that
# are meaningless apart, so it is counted, reported and removed as one thing.
CONTAINER_SUFFIXES = (".gdb", ".gdbindexes")

# Extensions that belong to a shapefile. Seven of them is a normal full set.
SHAPEFILE_SIDECARS = (".shp", ".shx", ".dbf", ".prj", ".cpg", ".sbn", ".sbx",
                      ".qix", ".shp.xml", ".idx", ".ain", ".aih", ".atx")

# The three a shapefile is broken without. .prj is the one that matters: a
# shapefile with no .prj carries no CRS at all, and the reader guesses.
SHAPEFILE_REQUIRED = (".shx", ".dbf", ".prj")

# Things that should essentially never be in a git history.
NEVER_COMMIT = (".gdb", ".sde", ".mdb", ".gdbindexes")

# An ArcGIS lock file. Esri's file geodatabase locking page says ArcGIS places
# *.lock files in the geodatabase folder and names one like
# xxx.PLUTO.15332.sr.lock, with the computer name inside. The lock types are
# sr, rd, wr and ed. A bare ".lock" suffix is NOT enough: Cargo.lock,
# poetry.lock, yarn.lock and Pipfile.lock are ordinary dependency pins that
# every repository with Python, Rust or JavaScript should commit. So a file is
# a lock of ours only when the name carries a lock type or a GIS dataset
# extension just before .lock, as in parcels.gdb.lock.
LOCK_RE = re.compile(r"\.(?:sr|rd|wr|ed|gdb|mdb|shp|dbf)\.lock$")

# Only these are opened and read for non-portable paths. .lyrx and .mapx are
# CIM documents, which are JSON, and they are where hard-coded drive letters
# hide behind a layer that looks portable in the Pro interface.
TEXT_SUFFIXES = (".lyrx", ".mapx", ".json", ".py", ".pyt", ".txt", ".md",
                 ".yml", ".yaml", ".xml", ".sql", ".cfg", ".ini", ".bat")

# Nothing larger than this is read for text scanning. A 200 MB "json" is not a
# document, and reading it to look for C:\ helps nobody.  # gdbfence: allow
TEXT_READ_LIMIT = 4 * 1000 * 1000

# =============================================================================
# End of CONFIGURATION.
# =============================================================================

# Finding codes.
BIG_DATASET = "BIG_DATASET"
INCOMPLETE_SHAPEFILE = "INCOMPLETE_SHAPEFILE"
NEVER_COMMIT_CODE = "NEVER_COMMIT"
NON_PORTABLE_PATH = "NON_PORTABLE_PATH"

# Only these two are fixed by removing the path from history. A shapefile
# missing its .prj is fixed by committing the .prj, and a hard-coded drive
# letter is fixed by editing the line, so offering to rewrite every commit for
# either one is the wrong remedy pointed at a real problem.
REMOVABLE = (BIG_DATASET, NEVER_COMMIT_CODE)

# An absolute drive letter: C:\Users or C:/Users, escaped or not. The word  # gdbfence: allow
# boundary keeps https:// and the like out of it.
DRIVE_RE = re.compile(r"\b[A-Za-z]:[\\/]")

# An inline waiver. A line carrying this marker is skipped by the content
# rules, so a file that must carry an example path can say so. This tool's
# own self-test fixtures need it, which is the honest test of the feature.
ALLOW_RE = re.compile(r"gdbfence:\s*allow")

# A UNC share. Written \\gisfiles\parcels in a .py and \\\\gisfiles\\\\parcels  # gdbfence: allow
# once JSON has escaped it, so the pattern has to survive both spellings.
#
# The leading group is the guard: a UNC path only counts at the START of a
# path, after a quote, an equals sign or whitespace. Without it, the CIM
# spelling of a RELATIVE path, "..\\data\\parcels.gdb", contains \\data\ and  # gdbfence: allow
# every portable layer file in the repository is reported as non-portable.
UNC_RE = re.compile(r"""(?:^|[\s"'=(\[,:])(\\{2,4}[A-Za-z0-9._$-]+\\)""")

# An ArcCatalog connection folder path, written with either separator and in
# any case, because Windows resolves it that way.
#
# "Database Connections\prod.sde" carries no drive letter and no UNC host,  # gdbfence: allow
# so DRIVE_RE and UNC_RE both structurally cannot see it, and a repository full
# of these scans clean. It is not portable: ArcGIS resolves it against
# %APPDATA%\ESRI\Desktop10.x\ArcCatalog in ONE user profile. The build agent has  # gdbfence: allow
# no such folder and neither does the service account, so the job runs at the
# desk it was written at and nowhere else. In a legacy script estate many files
# name the folder, and some of them held a connection path that no other rule
# here reported.
CONNECTION_FOLDER_RE = re.compile(r"Database Connections[\\/]", re.I)

# A toolbox inside the ArcGIS install tree. ArcMap kept its system toolboxes
# under ArcGIS\Desktop10.x\ArcToolbox\Toolboxes and ArcGIS Pro keeps them under  # gdbfence: allow
# ArcGIS\Pro\Resources\ArcToolbox\toolboxes. A script that hands either one to  # gdbfence: allow
# AddToolbox runs only where that one release is installed, at that one path.
# Pro 3.6 spells the folder ArcToolBox on disk. The match ignores case, because
# Windows does.
#
# The drive letter is not the defect here, and often there is none: the path is
# built from os.environ["ProgramFiles(x86)"] or %ProgramFiles%, which DRIVE_RE
# cannot see. The install tree itself is the defect. Esri's ImportToolbox
# reference says the core toolboxes are accessible in a script by default, so
# the line is not needed at all. The optional prefix only makes the message
# name the release, such as Desktop10.8.
INSTALL_TREE_RE = re.compile(
    r"(?:ArcGIS[\\/]+[^\\/\"',;]+[\\/]+(?:Resources[\\/]+)?)?"
    r"ArcToolbox[\\/]+Toolboxes[\\/]", re.I)

# One entry of a serialized field map, as FieldMappings.exportToString writes it
# and as ModelBuilder exports it into a script:
#
#     NAME "NAME" true true false 50 Text 0 0,First,#,<input path>,NAME,0,49
#
# The merge rules are the ones the FieldMap reference lists. Group 1 is the
# input path. One Append call can carry hundreds of these entries in a single
# string of several thousand characters. The scan below reports only the FIRST
# path on a line, so every later input path in that string was invisible: the
# report named one share, and a reviewer scrolling the line saw none.
#
# The field after the merge rule is the Join delimiter. It is "#" for every
# other rule, but ArcGIS Pro 3.6 writes a Join delimiter in double quotes, as in
# Join,", ",<path>, and the quoted text can hold a comma or a semicolon. The
# quoted form is tried first, with an optional run of backslashes in front of
# each quote for a string that escaped them.
FIELD_MAP_RE = re.compile(
    r",(?:First|Last|Join|Min|Max|Mean|Median|Sum|StDev|Count),"
    r'(?:\\*"[^"]*"|[^,;]*),([^,;]*)')

# A path made only of these characters needs no quoting in the printed
# filter-repo command. Anything else is double quoted. GIS paths have spaces in
# them as a matter of routine, and an unquoted --path C:/GIS Data/parcels.gdb is  # gdbfence: allow
# two arguments, neither of which filter-repo would ever find.
SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9._/@=+-]+$")


class Finding(object):
    """One thing wrong with one dataset, plus the path filter-repo would take."""

    def __init__(self, code, path, message, remedy_path=None,
                 remedy_paths=None):
        self.code = code
        self.path = path
        self.message = message
        # What git filter-repo needs, which is the .gdb directory rather than
        # the 340 files inside it.
        self.remedy_path = remedy_path or path
        # A shapefile is a stem, which is not a path git knows. Its remedy is
        # every member file, so this can hold several.
        self.remedy_paths = tuple(remedy_paths or (self.remedy_path,))

    def __repr__(self):
        return "Finding(%s, %r)" % (self.code, self.path)


# ----------------------------------------------------------------- pure core

def normalize(path):
    """One spelling for a path, so grouping and ignoring agree with each other.

    git reports forward slashes on every platform. Windows hands us backslashes.
    Everything below assumes the git spelling.
    """
    if path is None:
        raise ValueError("path cannot be None")
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.rstrip("/")


def splitext_gis(path):
    """Split an extension, treating roads.shp.xml as one .shp.xml sidecar."""
    if path.lower().endswith(".shp.xml"):
        return path[:-8], ".shp.xml"
    return os.path.splitext(path)


def dataset_of(path):
    """Return (dataset key, kind) for a file path. The whole classifier.

    Kinds are "gdb" for anything under a container directory, "shapefile" for a
    sidecar member, and "file" for everything else.

    Only ANCESTOR components are tested for a container suffix. That is the
    defect this shape exists to prevent: parcels.gdb.zip is a single file that
    happens to have .gdb in its name, and a substring test turns it into a
    directory that is never walked and a dataset that is never reported.
    """
    p = normalize(path)
    parts = p.split("/")
    for i, part in enumerate(parts[:-1]):
        if part.lower().endswith(CONTAINER_SUFFIXES):
            return "/".join(parts[:i + 1]), "gdb"
    stem, ext = splitext_gis(p)
    if ext.lower() in SHAPEFILE_SIDECARS:
        return stem, "shapefile"
    return p, "file"


def ignored(path, patterns):
    """True when the path, or any directory above it, matches an --ignore glob."""
    p = normalize(path)
    parts = p.split("/")
    prefixes = ["/".join(parts[:i + 1]) for i in range(len(parts))]
    # Both sides are folded, and fnmatchcase is used rather than fnmatch, which
    # calls os.path.normcase and therefore folds case on Windows and not on
    # Linux. Without this, --ignore "vendor/*" skips VENDOR/roads.shp under
    # ArcGIS Pro's Python and audits it under a plain python3, so the same
    # repository gets two verdicts depending on who ran the hook.
    for pattern in patterns:
        pat = normalize(pattern).lower()
        for candidate in prefixes:
            cand = candidate.lower()
            if fnmatch.fnmatchcase(cand, pat) or fnmatch.fnmatchcase(
                    cand.split("/")[-1], pat):
                return True
    return False


def group(entries, ignore=()):
    """Collapse (path, size) tuples into datasets keyed by dataset_of().

    Returns key -> {"kind", "files", "total", "exts"}.
    """
    datasets = {}
    for path, size in entries:
        if size is None or size < 0:
            raise ValueError("size must be a non-negative integer, got %r for %r"
                             % (size, path))
        p = normalize(path)
        if ignored(p, ignore):
            continue
        key, kind = dataset_of(p)
        ds = datasets.setdefault(key, {"kind": kind, "files": [], "total": 0,
                                       "exts": set()})
        ds["files"].append((p, size))
        ds["total"] += size
        ds["exts"].add(splitext_gis(p)[1].lower())
    return datasets


def human_size(n):
    """Bytes as the number a person would say out loud."""
    if n >= 1000000:
        return "%.1f MB" % (n / 1000000.0)
    if n >= 1000:
        return "%.1f kB" % (n / 1000.0)
    return "%d B" % n


def parse_size(text):
    """Accept 10MB, 500kB, 2.5M or a plain byte count. Decimal units."""
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\s*([kKmMgG]?)[bB]?\s*$", str(text))
    if not m:
        raise ValueError("cannot read a size from %r, try 10MB or 10000000"
                         % (text,))
    scale = {"": 1, "k": 1000, "m": 1000000, "g": 1000000000}[m.group(2).lower()]
    return int(float(m.group(1)) * scale)


def audit(entries, max_dataset_size=DEFAULT_MAX_DATASET_SIZE, ignore=(),
          per_file_limit=PER_FILE_LIMIT):
    """Findings for a list of (path, size) tuples. No disk, no git, no network.

    Everything this tool decides is decided here, which is why the self-test can
    check a 340 file geodatabase without one existing.
    """
    if max_dataset_size < 0:
        raise ValueError("--max-dataset-size cannot be negative")
    if per_file_limit < 0:
        raise ValueError("the per-file limit cannot be negative")

    datasets = group(entries, ignore)
    findings = []

    for key in sorted(datasets):
        ds = datasets[key]

        # Never-commit first, because it is true whatever the size says.
        if ds["kind"] == "gdb" and key.lower().endswith(NEVER_COMMIT):
            findings.append(Finding(
                NEVER_COMMIT_CODE, key,
                "a geodatabase directory (%d file(s) here) is binary and "
                "unmergeable, keep it out of git entirely" % len(ds["files"])))
        elif ds["kind"] == "file" and key.lower().endswith(NEVER_COMMIT):
            findings.append(Finding(
                NEVER_COMMIT_CODE, key,
                "%s files should never be committed" % splitext_gis(key)[1]))
        elif ds["kind"] == "file" and LOCK_RE.search(key.lower()):
            findings.append(Finding(
                NEVER_COMMIT_CODE, key,
                "an ArcGIS lock file should never be committed, it names a "
                "private process nobody else can clear"))

        # Dataset-shaped size. The per-file figure rides along in the message
        # because the whole point is that per-file checking saw nothing wrong.
        if ds["total"] > max_dataset_size:
            largest = max(size for _, size in ds["files"])
            note = ""
            if largest <= per_file_limit:
                note = (", and its largest single file is %s, under the %s "
                        "per-file rule" % (human_size(largest),
                                           human_size(per_file_limit)))
            findings.append(Finding(
                BIG_DATASET, key,
                "one dataset of %d file(s) totalling %s, over the %s limit%s"
                % (len(ds["files"]), human_size(ds["total"]),
                   human_size(max_dataset_size), note),
                remedy_paths=[p for p, _size in ds["files"]]
                if ds["kind"] == "shapefile" else None))

        # A shapefile is only a dataset when it is complete.
        if ds["kind"] == "shapefile" and ".shp" in ds["exts"]:
            missing = [e for e in SHAPEFILE_REQUIRED if e not in ds["exts"]]
            if missing:
                findings.append(Finding(
                    INCOMPLETE_SHAPEFILE, key + ".shp",
                    "incomplete shapefile, missing %s%s" % (
                        " ".join(missing),
                        ". Without .prj it carries no CRS and the reader guesses"
                        if ".prj" in missing else ""),
                    remedy_path=key + ".shp"))

    return findings


def strip_python_prose(text):
    """Split Python source into (code, prose), each keeping every offset.

    A drive letter in "ws = C:/gis/staging" is the defect this tool exists to  # gdbfence: allow
    catch. The same characters inside a comment explaining that defect are
    documentation, and flagging them makes the hook noisy enough to uninstall.
    gdbfence flagged its own source this way, twice, from two of its comments.

    Two views of the same text come back, both the same shape as the input:
    "code" with the comment and docstring SPANS blanked, and "prose" with
    everything else blanked. Only the spans are replaced, with spaces, so a line
    holding both code and a trailing comment keeps its code in one view and its
    comment in the other. Blanking whole lines instead hid a real hardcoded path
    that shared a line with a comment.

    The prose view exists so the waiver can be read from the comment ALONE. Read
    from the raw line, "gdbfence: allow" written inside a string literal waived
    the real hardcoded path sitting next to it on that line.

    Text that does not parse as Python comes back as itself twice, so the raw
    fallback scan still sees a waiver written anywhere on the line.
    """
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        # Not parseable as Python. Scan it raw rather than skipping it entirely.
        return text, text

    lines = text.split(chr(10))
    prev = None
    spans = []
    for kind, _text, start_pos, end_pos, _line in tokens:
        drop = False
        if kind == tokenize.COMMENT:
            drop = True
        elif kind == tokenize.STRING:
            # A docstring stands alone as a statement, so what precedes it opens
            # a logical line instead of continuing one.
            if prev in (None, tokenize.INDENT, tokenize.DEDENT,
                        tokenize.NEWLINE, tokenize.NL):
                drop = True
        if drop:
            spans.append((start_pos, end_pos))
        if kind not in (tokenize.NL, tokenize.COMMENT):
            prev = kind

    code = list(lines)
    prose = [" " * len(line) for line in lines]
    for (srow, scol), (erow, ecol) in spans:
        for row in range(srow, erow + 1):
            if row - 1 >= len(lines):
                # ponytail: defensive, never reached. No probed input gave a
                # token span past the last line, so coverage marks it missed.
                break
            line = lines[row - 1]
            begin = scol if row == srow else 0
            finish = ecol if row == erow else len(line)
            # Blanking preserves length, so the offsets of a later span on the
            # same line are still right after an earlier one has been applied.
            code[row - 1] = (code[row - 1][:begin] + " " * (finish - begin)
                             + code[row - 1][finish:])
            prose[row - 1] = (prose[row - 1][:begin] + line[begin:finish]
                              + prose[row - 1][finish:])
    return chr(10).join(code), chr(10).join(prose)


def path_root(path):
    """The non-portable root of one bare path, or None when it is portable.

    A UNC root is respelled as two backslashes, the host and one backslash, so
    the same share counts once whether the source escaped it or not.
    """
    p = path.strip().strip("\"'")
    m = UNC_RE.match(p)
    if m:
        return "\\\\%s\\" % m.group(1).strip("\\").lower()
    m = DRIVE_RE.match(p)
    if m:
        return m.group(0).upper()
    m = CONNECTION_FOLDER_RE.match(p)
    if m:
        return m.group(0)
    return None


def field_map_paths(line):
    """(non-portable roots, line) for every field map input path on one line.

    Each root comes back once per input path that has it, in order. The line
    comes back with those input paths blanked to spaces, so the ordinary rules
    still judge everything else on it and never report one of them twice.
    """
    roots = []
    for m in FIELD_MAP_RE.finditer(line):
        root = path_root(m.group(1))
        if root is None:
            continue
        roots.append(root)
        begin, finish = m.span(1)
        line = line[:begin] + " " * (finish - begin) + line[finish:]
    return roots, line


def scan_text(path, text):
    """Findings for the CONTENT of one text or CIM document.

    Kept apart from audit() so the size and completeness rules never need a file
    to be readable, and so this one is testable against a string literal.
    """
    # Split on newline only. str.splitlines() also breaks at a form feed, a
    # vertical tab and U+2028, while strip_python_prose() splits on newline, so
    # one such character shifted every waiver below it onto the wrong line.
    waiver_lines = text.split(chr(10))
    if path.lower().endswith((".py", ".pyt")):
        text, prose = strip_python_prose(text)
        waiver_lines = prose.split(chr(10))
    findings = []
    for line_no, line in enumerate(text.split(chr(10)), 1):
        # The waiver is NOT read from the line being scanned. The stripper has
        # already erased the comment carrying it by this point, so checking the
        # stripped line finds nothing and the waiver silently does not work.
        # In Python it is read from the comments and docstrings only, so that a
        # string literal holding the marker cannot waive the code beside it. In
        # anything else there is no comment syntax to trust, so the raw line is
        # the only thing there is to read.
        if line_no <= len(waiver_lines) and ALLOW_RE.search(
                waiver_lines[line_no - 1]):
            continue
        roots, line = field_map_paths(line)
        if roots:
            tally = []
            for root in roots:
                if root not in tally:
                    tally.append(root)
            findings.append(Finding(
                NON_PORTABLE_PATH, path,
                "line %d holds a field map with %d input path(s) that resolve "
                "on one network or machine only: %s"
                % (line_no, len(roots), ", ".join(
                    "%d under %s" % (roots.count(r), r) for r in tally))))
        # Checked first, because an install path often carries a drive letter
        # too, and "only resolves on the machine that wrote it" is the wrong
        # diagnosis for a path that exists wherever that release is installed.
        m = INSTALL_TREE_RE.search(line)
        if m:
            findings.append(Finding(
                NON_PORTABLE_PATH, path,
                "line %d holds the ArcGIS install-tree path \"%s\", which exists "
                "only where that ArcGIS release is installed. The core toolboxes "
                "need no AddToolbox" % (line_no, m.group(0))))
            continue
        m = DRIVE_RE.search(line)
        if m:
            findings.append(Finding(
                NON_PORTABLE_PATH, path,
                "line %d holds the absolute path \"%s\", which only resolves on "
                "the machine that wrote it" % (line_no, m.group(0))))
            continue
        m = UNC_RE.search(line)
        if m:
            findings.append(Finding(
                NON_PORTABLE_PATH, path,
                "line %d holds the UNC path \"%s\", which only resolves inside one "
                "network" % (line_no, m.group(1))))
            continue
        # Checked last, so a line that also carries a drive letter or a UNC host
        # keeps the older, more specific message.
        m = CONNECTION_FOLDER_RE.search(line)
        if m:
            findings.append(Finding(
                NON_PORTABLE_PATH, path,
                "line %d holds the ArcCatalog connection path \"%s\", which only "
                "resolves in the user profile that made the connection file"
                % (line_no, m.group(0))))
    return findings


def removable_paths(findings):
    """The dataset paths whose problem removal actually solves."""
    return sorted(set(p for f in findings if f.code in REMOVABLE
                      for p in f.remedy_paths))


def quote_path(path):
    """The path as one shell argument, quoted only when it has to be.

    Double quotes rather than single, because this line gets pasted into
    cmd.exe at least as often as into bash.
    """
    if SAFE_PATH_RE.match(path):
        return path
    if '"' in path or "\n" in path:
        # No quoting survives either character in both shells. A loud refusal
        # beats printing a destructive command that means a different path.
        raise ValueError("cannot write a shell-safe command for %r" % (path,))
    return '"%s"' % path


def filter_repo_command(paths):
    """The exact command that removes these paths from every commit.

    Printed, never run. It rewrites every hash in the repository and every
    collaborator has to re-clone, so the person who owns that decision is the
    person reading the output, not this tool.
    """
    if not paths:
        # --invert-paths with no --path at all is a command whose meaning
        # depends on the filter-repo version, and every reading of it is
        # destructive. Never print one.
        raise ValueError("no paths to remove, so there is no command to print")
    args = " ".join("--path %s" % quote_path(p) for p in sorted(set(paths)))
    return "git filter-repo --invert-paths --force %s" % args


def hook_interpreter(executable=None):
    """The interpreter the generated hook should call.

    "python" is not a command on a stock Ubuntu, which ships python3 and no
    unversioned alias. A hook heading "exec python" therefore fails to start,
    git reports the non-zero exit as a refusal, and that refusal looks like
    gdbfence blocking the commit when nothing was ever scanned. A clean commit
    is blocked the same way. The interpreter that ran --install is the one
    interpreter known to exist, so the hook names it.
    """
    exe = executable if executable is not None else sys.executable
    return exe or "python3"


def sh_quote(text):
    """Single-quote a string for /bin/sh. An interpreter path carries spaces."""
    return "'" + text.replace("'", "'" + chr(92) + "''") + "'"


def hook_command(tool_path, executable=None):
    """The shell command line the git hook runs, quoted for /bin/sh."""
    return "%s %s --staged" % (sh_quote(hook_interpreter(executable)),
                               sh_quote(tool_path))


def hook_script(tool_path, executable=None):
    """The plain git pre-commit hook, as text."""
    return ("#!/bin/sh" + chr(10)
            + "# Installed by gdbfence --install. Delete this file to remove it."
            + chr(10)
            + "exec " + hook_command(tool_path, executable)
            + chr(10))


def entry_word(text):
    """One word of a pre-commit entry, quoted for shlex.split.

    pre-commit runs shlex.split(entry) and executes the result with no shell
    (hook_cmd in pre_commit/lang_base.py). An unquoted interpreter path with a
    space in it, such as the default ArcGIS Pro one, therefore starts as a
    different program. Backslashes are respelled as forward slashes first,
    because shlex reads a backslash as an escape and Windows accepts both.
    """
    text = text.replace(chr(92), "/")
    if SAFE_PATH_RE.match(text):
        return text
    return '"%s"' % text.replace('"', chr(92) + '"')


def precommit_entry(tool_path, executable=None):
    """The .pre-commit-config.yaml block, as text."""
    command = "%s %s --staged" % (entry_word(hook_interpreter(executable)),
                                  entry_word(tool_path))
    if '"' in command:
        # A YAML plain scalar cannot start with a quote, and the double quotes
        # inside would end it early. Single quotes keep every character literal.
        command = "'%s'" % command.replace("'", "''")
    return ("-   repo: local" + chr(10)
            + "    hooks:" + chr(10)
            + "    -   id: gdbfence" + chr(10)
            + "        name: gdbfence" + chr(10)
            + "        entry: %s" % command + chr(10)
            + "        language: system" + chr(10)
            + "        pass_filenames: false" + chr(10))


def describe(findings):
    """Render findings as the lines the CLI prints."""
    out = []
    for f in findings:
        out.append("  %s  %s" % (f.code, f.path))
        out.append("      %s" % f.message)
    out.append("VERDICT: %s" % ("REFUSE" if findings else "CLEAN"))
    return out


# ------------------------------------------------------------------------ io

def git(args, cwd=None):
    """Run a read-only git command. Returns stdout, or None when git says no."""
    try:
        out = subprocess.check_output(["git"] + args, cwd=cwd,
                                      stderr=subprocess.PIPE)
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.decode("utf-8", "replace")


def staged_entries():
    """(path, size) for every file git has staged. Sizes come from the index.

    git lists the files inside parcels.gdb individually, which is exactly the
    input the core wants: the core does the grouping.

    -z is not optional. Without it core.quotePath, which is on by default,
    prints a path holding any non-ASCII character as "donn\303\251es.shp",
    quotes and all. That spelling matches nothing on disk and nothing in the
    index, so a 20 MB donnees.shp was dropped from the audit in silence.
    """
    out = git(["diff", "--cached", "--name-only", "-z",
               "--diff-filter=ACMR"])
    if out is None:
        return None
    entries = []
    for path in out.split("\0"):
        if not path:
            continue
        size = git(["cat-file", "-s", ":" + path])
        if size is not None and size.strip().isdigit():
            entries.append((path, int(size.strip())))
        elif os.path.isfile(path):
            entries.append((path, os.path.getsize(path)))
    return entries


def walk_entries(paths, unreadable=None, walker=os.walk):
    """(path, size) for the command line arguments, walking any directory.

    main refuses a path that does not exist before calling this, so os.walk
    over a missing directory yielding nothing is not a silent pass here.

    A directory the walk cannot enter and a file it cannot measure are skipped,
    and each one is appended to UNREADABLE when a list is passed. The caller
    decides what an audit that could not look at something may claim. WALKER is
    a seam for the self-test, which cannot count on a permission being denied.
    """
    entries = []

    def failed(exc):
        if unreadable is not None:
            unreadable.append(exc.filename)

    for arg in paths:
        if os.path.isfile(arg):
            entries.append((arg, os.path.getsize(arg)))
            continue
        for root, dirs, files in walker(arg, onerror=failed):
            if ".git" in dirs:
                dirs.remove(".git")
            for name in files:
                full = os.path.join(root, name)
                try:
                    entries.append((full, os.path.getsize(full)))
                except OSError as exc:
                    exc.filename = full
                    failed(exc)
    return entries


def document_text(path, size, staged=False, unreadable=None):
    """The text of a document worth scanning, or None. Never raises on binary.

    None also means "skipped on purpose": too big, not a document suffix, or a
    NUL byte. A document that SHOULD have been read and could not be is the
    other kind, and its path is appended to UNREADABLE when a list is passed.

    With --staged this reads the INDEX, not the working tree. A hook that reads
    the working tree is walked straight past: stage the .lyrx with the drive
    letter in it, fix the file afterwards, and the hook blesses the fixed copy
    while git commits the broken one. Verified by doing exactly that.
    """
    if size > TEXT_READ_LIMIT:
        return None
    if not normalize(path).lower().endswith(TEXT_SUFFIXES):
        return None
    if staged:
        text = git(["show", ":" + path])
    else:
        try:
            with open(path, "rb") as fh:
                text = fh.read().decode("utf-8", "replace")
        except (OSError, IOError):
            text = None
    if text is None:
        if unreadable is not None:
            unreadable.append(path)
        return None
    if "\x00" in text:
        return None
    # A UTF-8 byte order mark sits in front of the first line and hid a UNC path
    # there, since the leading-delimiter class of UNC_RE has no BOM in it.
    return text.lstrip(chr(0xFEFF))


def in_history(path):
    """True when git already has this path in a commit."""
    out = git(["log", "--oneline", "-1", "--", path])
    return bool(out and out.strip())


def install(tool_path, apply_it):
    """Write the git pre-commit hook. Prints the pre-commit entry either way."""
    print("pre-commit-hooks entry for .pre-commit-config.yaml:")
    print("")
    print(precommit_entry(tool_path))

    hook_dir = git(["rev-parse", "--git-path", "hooks"])
    if hook_dir is None:
        print("error: not inside a git repository, so there is no hook to "
              "write. The entry above still works.", file=sys.stderr)
        return 2
    hook_dir = hook_dir.strip()
    hook = normalize(os.path.join(hook_dir, "pre-commit"))

    if os.path.exists(hook):
        print("error: %s already exists. Refusing to overwrite it. Add this "
              "line to it yourself:\n  %s" % (hook, hook_command(tool_path)),
              file=sys.stderr)
        return 2
    if not apply_it:
        print("Would write %s. Re-run with --apply to write it." % hook)
        return 0
    try:
        if not os.path.isdir(hook_dir):
            os.makedirs(hook_dir)
        # Binary, so the file on disk is byte for byte the text printed above.
        # Text mode turns every newline into CRLF on Windows, and a /bin/sh
        # hook whose last line ends "--staged\r" passes a flag no argument
        # parser accepts. Git for Windows tolerates it; dash and busybox, which
        # is what the same repository meets in WSL or in a container, do not.
        with open(hook, "wb") as fh:
            fh.write(hook_script(tool_path).encode("utf-8"))
        os.chmod(hook, 0o755)
    except (OSError, IOError) as exc:
        print("error: could not write %s: %s" % (hook, exc), file=sys.stderr)
        return 2
    print("Wrote %s" % hook)
    print("It runs %s from the repository root, so keep a copy there."
          % tool_path)
    return 0


# ------------------------------------------------------------------ self-test

def take_env():
    """Remove and return every variable that could steer the self-test's git.

    GIT_DIR, GIT_INDEX_FILE and GIT_WORK_TREE are set when this runs from a git
    hook, from git rebase -x or from git bisect run. Left in place, the throwaway
    repository's init, config and commit steps act on the CALLER's repository
    instead: they rewrote its user.name and added a commit. The tool's own
    GDBFENCE_MAX_DATASET_SIZE would change the size assertions the same way.
    """
    taken = {}
    for key in list(os.environ):
        if key.startswith("GIT_") or key == "GDBFENCE_MAX_DATASET_SIZE":
            taken[key] = os.environ.pop(key)
    return taken


def self_test():
    """Assertions over the decision core, then over the io layer.

    Nothing here reaches the network, and nothing here touches the repository it
    is run from. The io half writes to a temporary directory and drives git
    inside it, because the hook, the read from the index and the printed
    filter-repo remedy cannot be tested any other way.
    """
    held = take_env()
    passed = [0]
    failed = []

    def check(cond, label):
        if cond:
            passed[0] += 1
            print("PASS  %s" % label)
        else:
            failed.append(label)
            print("FAIL  %s" % label)

    def raises(fn, label):
        try:
            fn()
        except ValueError:
            check(True, label)
        except Exception as exc:
            check(False, "%s (wrong exception %r)" % (label, exc))
        else:
            check(False, "%s (no error raised)" % label)

    def codes(findings):
        return [f.code for f in findings]

    print("gdbfence self-test: no network, a temporary git repo for the io layer")
    print("-" * 68)

    # ---- the classifier
    check(dataset_of("data/parcels.gdb/a00000001.gdbtable")
          == ("data/parcels.gdb", "gdb"),
          "a file under a .gdb belongs to that .gdb")
    check(dataset_of("data/parcels.gdb/idx/a.gdbindexes/x.bin")[0]
          == "data/parcels.gdb",
          "the outermost container wins over a nested one")
    check(dataset_of("roads.shp") == ("roads", "shapefile"),
          "a .shp is a shapefile dataset keyed by its stem")
    check(dataset_of("roads.prj")[0] == "roads",
          "a .prj groups with the .shp of the same stem")
    check(dataset_of("roads.shp.xml")[0] == "roads",
          "roads.shp.xml groups with roads, not with a dataset called roads.shp")
    check(dataset_of("notes.md") == ("notes.md", "file"),
          "an ordinary file is its own dataset")
    check(normalize("./data/roads.shp") == "data/roads.shp",
          "a leading ./ is dropped, so git's spelling and the walker's agree")
    check(normalize("././data/") == "data",
          "a repeated ./ is dropped and a trailing slash with it")
    check(dataset_of("data\\parcels.gdb\\a.gdbtable")[0] == "data/parcels.gdb",
          "a windows path is read the same as a git path")
    check(dataset_of("DATA/PARCELS.GDB/A.GDBTABLE")[0] == "DATA/PARCELS.GDB",
          "an uppercase .GDB is still a container directory")
    check(dataset_of("GIS Data/tax parcels.gdb/a.gdbtable")[0]
          == "GIS Data/tax parcels.gdb",
          "a path with spaces in it groups like any other")

    # ---- THE PINNED DEFECT: .gdb inside a name is not a .gdb directory
    check(dataset_of("archive/parcels.gdb.zip")
          == ("archive/parcels.gdb.zip", "file"),
          "parcels.gdb.zip is ONE FILE, never walked as a directory  <-- pinned defect")
    d = group([("archive/parcels.gdb.zip", 50000000)])
    check(len(d) == 1 and d["archive/parcels.gdb.zip"]["kind"] == "file",
          "the zip forms a single one-file dataset  <-- pinned defect")
    f = audit([("archive/parcels.gdb.zip", 50000000)])
    check(NEVER_COMMIT_CODE not in codes(f),
          "the zip is not reported as a geodatabase  <-- pinned defect")
    check(BIG_DATASET in codes(f), "the zip is still reported for its own size")
    # The rule has two halves and each one needs its own assertion. The slice
    # is the first half: ONLY ancestors are tested, so a plain file that is
    # itself named .gdb is a file. Dropping the slice keeps the same dataset
    # key and changes only the kind, so nothing above this line goes red.
    check(dataset_of("data/parcels.gdb") == ("data/parcels.gdb", "file"),
          "a plain file named .gdb is a FILE, not a directory of 1  <-- pinned defect")
    check(audit([("data/parcels.gdb", 10)])[0].message
          == ".gdb files should never be committed",
          "so it is refused as a file, not described as a directory of files")
    # endswith is the second half. A directory whose name merely CONTAINS
    # .gdb is not a geodatabase, and a substring test would swallow everything
    # under it into one dataset named after a directory git has no such path
    # for, which is a filter-repo command that removes nothing.
    check(dataset_of("archive.gdb.backup/notes.txt")
          == ("archive.gdb.backup/notes.txt", "file"),
          "a directory whose name merely CONTAINS .gdb is not a container  <-- pinned defect")
    check(codes(audit([("archive.gdb.backup/a.bin", 50000000)])) == [BIG_DATASET],
          "so its contents are not refused as a geodatabase")

    # ---- the headline: dataset-shaped size against per-file size
    gdb = [("data/parcels.gdb/a%08d.gdbtable" % i, 411000) for i in range(340)]
    d = group(gdb)
    check(len(d) == 1, "340 files under one .gdb group into ONE dataset")
    check(d["data/parcels.gdb"]["total"] == 139740000,
          "340 files of 411 kB is ONE 139.7 MB dataset, not 340 small files")
    check(max(s for _, s in gdb) < PER_FILE_LIMIT,
          "every one of those 411 kB files passes the 500 kB per-file rule")
    f = audit(gdb)
    big = [x for x in f if x.code == BIG_DATASET]
    check(len(big) == 1,
          "the 139.7 MB dataset is refused while all 340 files pass "
          "check-added-large-files")
    check("139.7 MB" in big[0].message, "the report states the dataset total")
    check("411.0 kB" in big[0].message and "512.0 kB" in big[0].message,
          "the report states the largest file and the per-file rule it passed")
    check(big[0].path == "data/parcels.gdb",
          "the finding names the .gdb, not one of its 340 files")
    check(NEVER_COMMIT_CODE in codes(f), "the .gdb is also refused outright")

    # ---- the size rule itself
    check(BIG_DATASET not in codes(audit([("data/small.gdb/x", 9000000)])),
          "a 9 MB geodatabase is under the 10 MB limit")
    check(BIG_DATASET not in codes(audit([("big.tif", 10000000)])),
          "exactly the limit is allowed, the limit is inclusive")
    check(BIG_DATASET in codes(audit([("big.tif", 10000001)])),
          "one byte over the limit is reported")
    check(BIG_DATASET in codes(audit([("big.tif", 2000000)],
                                     max_dataset_size=1000000)),
          "a lower --max-dataset-size reports what the default allowed")
    check(codes(audit([("small.csv", 10)])) == [],
          "a small ordinary file produces nothing")
    f = audit([("imagery/lidar.tif", 80000000)])
    check(codes(f) == [BIG_DATASET],
          "a single 80 MB GeoTIFF is one oversized dataset")
    check("per-file rule" not in f[0].message,
          "a file that is ITSELF over the per-file limit is never described as "
          "passing it  <-- pinned defect")
    # The boundary between those two messages. A file of exactly 512.0 kB is
    # what check-added-large-files ALLOWS, so this is the case the note exists
    # to describe, and a strict comparison here would drop it in silence.
    edge = audit([("data/edge.gdb/a%d.gdbtable" % i, PER_FILE_LIMIT)
                  for i in range(30)])
    edge = [x for x in edge if x.code == BIG_DATASET][0]
    check("under the 512.0 kB per-file rule" in edge.message,
          "a largest file of EXACTLY the per-file limit still passed it, so the "
          "note is still printed  <-- pinned defect")

    # ---- the shapefile sidecar set
    part = [("roads.shp", 100), ("roads.shx", 10), ("roads.dbf", 50)]
    f = audit(part)
    check(codes(f) == [INCOMPLETE_SHAPEFILE],
          "a 3 of 7 shapefile set is INCOMPLETE")
    check(".prj" in f[0].message, "the report names the missing .prj")
    check("CRS" in f[0].message, "the report says why .prj is the one that matters")
    check(f[0].path == "roads.shp", "the finding is reported against the .shp")
    full = part + [("roads.prj", 5), ("roads.cpg", 5), ("roads.sbn", 5),
                   ("roads.sbx", 5)]
    check(codes(audit(full)) == [], "a complete 7 file shapefile produces nothing")
    f = audit([("roads.shp", 1), ("roads.prj", 1), ("roads.dbf", 1)])
    check(codes(f) == [INCOMPLETE_SHAPEFILE],
          "a set with a .prj but no .shx is still incomplete")
    check(".shx" in f[0].message and ".prj" not in f[0].message,
          "only the extensions actually missing are named")
    check(codes(audit([("roads.prj", 5), ("roads.dbf", 5)])) == [],
          "sidecars with no .shp are not judged as a shapefile")
    check(codes(audit([("ROADS.SHP", 1), ("ROADS.SHX", 1), ("ROADS.DBF", 1),
                       ("ROADS.PRJ", 1)])) == [],
          "an uppercase but complete shapefile set produces nothing")
    check(codes(audit([("ROADS.SHP", 1), ("ROADS.SHX", 1), ("ROADS.DBF", 1)]))
          == [INCOMPLETE_SHAPEFILE],
          "an uppercase set missing its .PRJ is still incomplete")
    # A characterisation test, not a wish: extensions are matched without
    # regard to case, the name before the extension is not, and the README
    # says so under Limits.
    check(codes(audit([("ROADS.SHP", 1), ("ROADS.SHX", 1), ("ROADS.DBF", 1),
                       ("roads.prj", 1)])) == [INCOMPLETE_SHAPEFILE],
          "sidecars that disagree about the case of the NAME are two datasets")
    check(codes(audit([("roads.shp", 6000000), ("roads.dbf", 6000000),
                       ("roads.shx", 10), ("roads.prj", 10)])) == [BIG_DATASET],
          "a shapefile's size is the sum of its sidecars")
    check(codes(audit([("roads.shp", 6000000), ("roads.dbf", 6000000)]))
          == [BIG_DATASET, INCOMPLETE_SHAPEFILE],
          "one shapefile can be too big and incomplete at the same time")

    # ---- ignoring
    check(codes(audit(full, ignore=("*.shp",))) == [],
          "an --ignore glob drops the file it matches")
    vendor = [("vendor/" + p, s) for p, s in full]
    check(codes(audit(vendor, ignore=("vendor/*",))) == [],
          "a complete shapefile under an ignored path produces nothing")
    check(codes(audit([("vendor/roads.shp", 1)], ignore=("vendor/*",))) == [],
          "an incomplete shapefile under an ignored path produces nothing either")
    check(codes(audit(gdb, ignore=("data/parcels.gdb",))) == [],
          "ignoring the .gdb directory drops all 340 files under it")
    check(ignored("data/parcels.gdb/x.gdbtable", ["*.gdb"]),
          "a glob matches a directory above the file")
    check(not ignored("data/roads.shp", ["vendor/*"]),
          "an unrelated path is not ignored")
    check(ignored("VENDOR/roads.shp", ["vendor/*"]),
          "--ignore folds case the same way on every platform  <-- pinned defect")
    check(ignored("data/ROADS.SHP", ["*.shp"]),
          "an uppercase file matches a lowercase glob  <-- pinned defect")
    check(codes(audit([("VENDOR/roads.shp", 1)], ignore=("vendor/*",))) == [],
          "the case-folded ignore reaches audit, not only ignored()")
    # Both sides are folded, and every assertion above this line writes the
    # PATTERN in lower case, so they hold only the path side. A person typing
    # --ignore VENDOR/* on the command line folds the other way.
    check(ignored("vendor/roads.shp", ["VENDOR/*"]),
          "an uppercase GLOB matches a lowercase path too  <-- pinned defect")
    check(codes(audit([("vendor/roads.shp", 1)], ignore=("VENDOR/*",))) == [],
          "and that direction reaches audit as well")
    # A pattern with no slash in it is matched against the basename, so
    # --ignore "*.tif" and --ignore "roads.shp" both work at any depth. The
    # full-path attempt alone misses the second one, because fnmatch has no
    # leading wildcard to get past "data/".
    check(ignored("data/gis/roads.shp", ["roads.shp"]),
          "a bare filename glob matches that file at any depth")
    check(ignored("data/gis/roads.shp", ["gis"]),
          "and a bare directory name ignores everything under it, so --ignore "
          "vendor needs no trailing glob")
    check(not ignored("data/gis/roads.shp", ["road"]),
          "a bare name is matched whole, never as a prefix of a longer one")

    # ---- things that should never be committed
    check(codes(audit([("conn.sde", 10)])) == [NEVER_COMMIT_CODE],
          "a .sde connection file is refused")
    check(codes(audit([("parcels.gdb.lock", 10)])) == [NEVER_COMMIT_CODE],
          "a .lock file is refused")
    check(codes(audit([("old/parcels.mdb", 10)])) == [NEVER_COMMIT_CODE],
          "a personal geodatabase .mdb is refused")
    check(codes(audit([("parcels.gdbindexes", 10)])) == [NEVER_COMMIT_CODE],
          "a .gdbindexes file is refused")
    check(codes(audit([("x.gdbindexes/a.bin", 10)])) == [NEVER_COMMIT_CODE],
          "and so is a .gdbindexes directory, as one dataset")
    check(codes(audit([("notes.txt", 10)])) == [],
          "an ordinary text file is not refused")
    # A bare .lock suffix refused Cargo.lock, poetry.lock and yarn.lock, which
    # every repository with Python, Rust or JavaScript commits on purpose.
    check(audit([("Cargo.lock", 10), ("poetry.lock", 10), ("yarn.lock", 10),
                 ("Pipfile.lock", 10), ("app/package.lock", 10)]) == [],
          "a dependency lock file is not an ArcGIS lock  <-- pinned defect")
    for kind in ("sr", "rd", "wr", "ed", "gdb", "mdb", "shp", "dbf"):
        check(codes(audit([("data/Parcels.TESTPC.7724.1439.%s.lock" % kind,
                            10)])) == [NEVER_COMMIT_CODE],
              "an ArcGIS %s lock file is still refused" % kind)
    check(codes(audit([("data/PARCELS.TESTPC.7724.SR.LOCK", 10)]))
          == [NEVER_COMMIT_CODE],
          "the lock file rule folds case, as Windows does")
    check(codes(audit([("data/x.gdb/a.TESTPC.1.2.sr.lock", 10)]))
          == [NEVER_COMMIT_CODE],
          "a lock file inside a .gdb is one finding for the .gdb, not two")
    shp_set = [("data/roads" + e, 600000) for e in (".shp", ".dbf", ".shx", ".prj")]
    check(removable_paths(audit(shp_set, max_dataset_size=1000000))
          == ["data/roads.dbf", "data/roads.prj", "data/roads.shp",
              "data/roads.shx"],
          "an oversize shapefile is offered to filter-repo by its member files, "
          "since its stem is no path git knows  <-- pinned defect")

    # ---- non-portable paths in text and CIM documents
    cim = ('{"dataConnection": {"workspaceConnectionString": '
           '"DATABASE=C:\\\\GIS\\\\parcels.gdb"}}')  # gdbfence: allow
    f = scan_text("parcels.lyrx", cim)
    check(codes(f) == [NON_PORTABLE_PATH],
          "a CIM document with an absolute user path is non-portable")
    check("line 1" in f[0].message, "the report gives the line number")
    rel = ('{"dataConnection": {"workspaceConnectionString": '
           '"DATABASE=..\\\\data\\\\parcels.gdb"}}')
    check(scan_text("parcels.lyrx", rel) == [],
          "the same CIM document with a relative path is fine  <-- pinned defect")
    check(scan_text("etl.py", 'p = "..\\\\data\\\\roads.shp"') == [],
          "an escaped relative path is not a UNC share  <-- pinned defect")
    check(codes(scan_text("etl.py", 'ws = r"D:/gis/staging"'))  # gdbfence: allow
          == [NON_PORTABLE_PATH],
          "a forward slash drive letter is caught too")
    check(codes(scan_text("etl.py", 'ws = r"\\\\gisfiles\\parcels\\current"'))  # gdbfence: allow
          == [NON_PORTABLE_PATH],
          "a UNC share path is non-portable")
    check(codes(scan_text("etl.py", '{"p": "\\\\\\\\gisfiles\\\\\\\\parcels"}'))
          == [NON_PORTABLE_PATH],
          "a UNC path survives JSON escaping")
    check(scan_text("readme.md", "see https://example.org/a") == [],
          "a URL is not a drive letter")
    check(scan_text("etl.py", 'ws = "./data/parcels.gdb"') == [],
          "a relative workspace is fine")
    check(len(scan_text("a.py", 'x = "C:/a"\ny = 1\nz = "E:/b"')) == 2,  # gdbfence: allow
          "every offending line is reported, not just the first")

    # ---- the ArcCatalog connection folder. No drive letter and no UNC host, so
    # the two rules above cannot see it, and a whole repository of these used to
    # scan clean.
    bs = chr(92)
    f = scan_text("etl.py", 'ws = "Database Connections' + bs + bs + 'prod.sde"')
    check(codes(f) == [NON_PORTABLE_PATH],
          "a per-user connection folder path is non-portable  <-- pinned defect")
    check("Database Connections" in f[0].message and "line 1" in f[0].message,
          "the report names the connection folder and the line")
    check(codes(scan_text("etl.py", 'ws = "Database Connections/prod.sde"'))  # gdbfence: allow
          == [NON_PORTABLE_PATH],
          "the forward slash spelling is caught too")
    check(codes(scan_text("etl.py", 'ws = "database connections/prod.sde"'))  # gdbfence: allow
          == [NON_PORTABLE_PATH],
          "windows folds the case of the folder, so the rule does too")
    check(scan_text("etl.py", 'note = "Database Connections are per user"') == [],
          "the folder NAME without a path separator is prose, not a path")
    check(scan_text("a.py", "# Database Connections" + bs + "prod.sde is per-user")
          == [],
          "a connection path inside a python comment is not flagged  <-- pinned defect")
    check(scan_text("a.py", 'ws = "Database Connections' + bs + bs
                    + 'prod.sde"  # gdbfence: allow') == [],
          "the waiver covers the connection rule like every other content rule")
    both = scan_text("etl.py", 'ws = "C:/x/Database Connections/prod.sde"')  # gdbfence: allow
    check(len(both) == 1 and "absolute path" in both[0].message,
          "a line carrying both keeps the drive letter message, and reports once")

    # ---- a toolbox in the ArcGIS install tree. Built from an environment
    # variable it carries no drive letter, so DRIVE_RE never saw it and the
    # line scanned clean on every machine that does not have that release.
    desk = (bs + "ArcGIS" + bs + "Desktop10.8" + bs + "ArcToolbox" + bs
            + "Toolboxes" + bs + "Data Management Tools.tbx")
    env_line = ('arcpy.AddToolbox(os.environ["ProgramFiles(x86)"] + r"'
                + desk + '")')
    f = scan_text("etl.py", env_line)
    check(codes(f) == [NON_PORTABLE_PATH],
          "an install-tree toolbox built from an environment variable is "
          "non-portable  <-- pinned defect")
    check("Desktop10.8" in f[0].message and "line 1" in f[0].message,
          "the report names the release and the line")
    check("need no AddToolbox" in f[0].message,
          "and says the core toolboxes need no AddToolbox at all")
    pro = ("C:" + bs + "Program Files" + bs + "ArcGIS" + bs + "Pro" + bs
           + "Resources" + bs + "ArcToolBox" + bs + "toolboxes" + bs
           + "Analysis Tools.tbx")
    f = scan_text("etl.py", 'arcpy.AddToolbox(r"' + pro + '")')
    check(len(f) == 1 and "install-tree" in f[0].message
          and "absolute path" not in f[0].message,
          "a Pro install path with a drive letter reports once, as an install "
          "path and not as a machine-local one")
    check("Pro" + bs + "Resources" + bs + "ArcToolBox" in f[0].message,
          "the Pro 3.6 spelling on disk, ArcToolBox, is matched with its "
          "Resources folder")
    check(codes(scan_text("etl.py", 'tbx = "ArcGIS/Pro/Resources/ArcToolbox/'
                                    'toolboxes/Analysis Tools.tbx"'))
          == [NON_PORTABLE_PATH],
          "the forward slash spelling is caught too")
    check(codes(scan_text("tools.json", '{"tbx": "ArcToolbox' + bs * 2
                          + 'Toolboxes' + bs * 2 + 'x.tbx"}'))
          == [NON_PORTABLE_PATH],
          "a json-escaped install path is caught too")
    check(codes(scan_text("run.bat", "set TBX=%ProgramFiles%" + bs + "ArcGIS"
                          + bs + "Pro" + bs + "Resources" + bs + "ArcToolbox"
                          + bs + "toolboxes" + bs + "x.tbx"))
          == [NON_PORTABLE_PATH],
          "a batch file naming the install tree through %ProgramFiles% is caught")
    check(scan_text("a.py", "# AddToolbox from ArcToolbox" + bs + "Toolboxes"
                    + bs + " is not needed in Pro") == [],
          "an install-tree path inside a python comment is not flagged  <-- pinned defect")
    check(scan_text("etl.py", 'arcpy.AddToolbox("./tools/qa_checks.atbx")') == [],
          "a custom toolbox at a relative path is fine")
    check(scan_text("notes.md", "the ArcToolbox Toolboxes folder") == [],
          "the folder NAMES without a path separator are prose, not a path")
    check(scan_text("etl.py", env_line + "  # gdbfence: allow") == [],
          "the waiver covers the install-tree rule like every other content rule")
    check(removable_paths(scan_text("etl.py", env_line)) == [],
          "an install-tree path is NOT offered to filter-repo, you delete the line")

    # ---- non-portable paths inside a serialized field map. One Append call can
    # carry a field map of several thousand characters, and the scan reported
    # only the FIRST path on a line. 55 input paths on one share and 1 on a
    # second share read as one finding naming the first share.
    def fm_entry(name, src):
        # The shape FieldMappings.exportToString writes, copied from a real
        # call under ArcGIS Pro 3.6 against a synthetic feature class.
        return '%s "%s" true true false 50 Text 0 0,First,#,%s,%s,0,49' % (
            name, name, src, name)

    def unc(host):
        return bs * 2 + host + bs + "share" + bs + "a.gdb" + bs + "roads"

    def append_line(entries, first="in_fc"):
        return ('arcpy.management.Append("%s", "out_fc", "NO_TEST", r\''
                % first + ";".join(entries) + "')")

    many = [fm_entry("F%03d" % i, unc("filesrv01")) for i in range(55)]
    long_line = append_line(many + [fm_entry("OWNER", unc("filesrv02"))])
    check(len(long_line) > 4000,
          "the fixture is one line of more than 4,000 characters")
    f = scan_text("etl.py", long_line)
    check(len(f) == 1 and "field map with 56 input path(s)" in f[0].message,
          "every input path in a long field map is counted, not just the "
          "first  <-- pinned defect")
    check("55 under " + bs * 2 + "filesrv01" + bs in f[0].message
          and "1 under " + bs * 2 + "filesrv02" + bs in f[0].message,
          "the second share, hidden behind the first, is named  <-- pinned defect")
    # A drive letter early in the string used to win the line, so the shares
    # after it were never reported at all.
    hidden = append_line([fm_entry("A", "C:" + bs + "scratch" + bs + "a.gdb"
                                   + bs + "roads")]
                         + [fm_entry("B%d" % i, unc("filesrv02"))
                            for i in range(3)])
    f = scan_text("etl.py", hidden)
    check(len(f) == 1 and "1 under C:" + bs in f[0].message
          and "3 under " + bs * 2 + "filesrv02" + bs in f[0].message,
          "shares hidden behind an earlier drive letter are counted  <-- pinned defect")
    portable = append_line([fm_entry("NAME", "roads_lyr"),
                            fm_entry("ID", "./data/a.gdb/roads")])
    check(scan_text("etl.py", portable) == [],
          "a field map whose inputs are layers or relative paths is fine")
    outside = append_line([fm_entry("NAME", "roads_lyr")],
                          first="D:/gis/in.gdb/roads")  # gdbfence: allow
    f = scan_text("etl.py", outside)
    check(len(f) == 1 and "absolute path" in f[0].message,
          "a path OUTSIDE a portable field map is still judged by the "
          "ordinary rules")
    f = scan_text("etl.py", append_line([fm_entry("NAME", unc("filesrv01"))],
                                        first="D:/gis/in.gdb/roads"))  # gdbfence: allow
    check(len(f) == 2 and "field map with 1" in f[0].message
          and "absolute path" in f[1].message,
          "a bad field map AND a bad path beside it are two findings, the share "
          "is not reported twice")
    f = scan_text("etl.py", append_line([
        fm_entry("A", unc("filesrv01")),
        fm_entry("B", bs * 4 + "FILESRV01" + bs * 2 + "share" + bs * 2 + "x"),
    ]))
    check(len(f) == 1 and "2 under " + bs * 2 + "filesrv01" + bs in f[0].message,
          "an escaped or upper-case spelling of the same share counts as that "
          "share")
    f = scan_text("etl.py", append_line([
        fm_entry("A", "Database Connections" + bs + "prod.sde" + bs + "roads")]))
    check(len(f) == 1 and "1 under Database Connections" in f[0].message,
          "a connection folder input path is counted in the field map too")
    check(codes(scan_text("etl.py", append_line([
        fm_entry("A", unc("filesrv01")).replace(",First,", ",Mean,")])))
        == [NON_PORTABLE_PATH], "another documented merge rule is read as a field map")
    f = scan_text("etl.py", append_line([
        fm_entry("A", unc("filesrv01")).replace(",First,", ",Bogus,")]))
    check(len(f) == 1 and "field map" not in f[0].message
          and "UNC path" in f[0].message,
          "an undocumented merge rule is not a field map, so the ordinary UNC "
          "rule reports it")
    # Every rule the FieldMap reference lists, written out LITERALLY. Looping
    # over the regex would only ever test what it already holds: dropping Count
    # from FIELD_MAP_RE left an earlier version of this self-test green.
    for rule in ("First", "Last", "Join", "Min", "Max", "Mean", "Median", "Sum",
                 "StDev", "Count"):
        f = scan_text("etl.py", append_line([
            fm_entry("A", unc("filesrv01")).replace(",First,", "," + rule + ","),
            fm_entry("B", unc("filesrv02"))]))
        check(len(f) == 1 and "field map with 2 input path(s)" in f[0].message
              and "1 under " + bs * 2 + "filesrv02" + bs in f[0].message,
              "the %s merge rule is read as a field map, so the share behind "
              "it is named  <-- pinned defect" % rule)

    # ArcGIS Pro 3.6 writes a Join delimiter in double quotes, and the text can
    # hold a comma or a semicolon. The delimiter field used to stop at the
    # first comma, so the Join entry was no field map entry at all and the
    # second share on the line was never named.
    def join_entry(src, delim):
        return ('A "A" true true false 50 Text 0 0,Join,%s,%s,A,0,49'
                % (delim, src))

    for label, delim in (("comma and space", '", "'), ("comma", '","'),
                         ("semicolon", '";"'),
                         ("comma and space inside escaped quotes",
                          bs + '", ' + bs + '"')):
        f = scan_text("etl.py", append_line([
            join_entry(unc("filesrv01"), delim),
            join_entry(unc("filesrv02"), delim)]))
        check(len(f) == 1 and "field map with 2 input path(s)" in f[0].message
              and "1 under " + bs * 2 + "filesrv01" + bs in f[0].message
              and "1 under " + bs * 2 + "filesrv02" + bs in f[0].message,
              "a Join delimiter of %s does not hide the second share  "
              "<-- pinned defect" % label)
    f = scan_text("etl.py", append_line([
        join_entry(unc("filesrv01"), '", "'),
        join_entry(unc("filesrv02"), '", "'),
        fm_entry("C", unc("filesrv03"))]))
    check(len(f) == 1 and "field map with 3 input path(s)" in f[0].message
          and "filesrv03" in f[0].message and "filesrv02" in f[0].message,
          "two Join entries and a First entry are three paths on three shares  <-- pinned defect")
    check(scan_text("a.py", "# fm = '" + fm_entry("A", unc("filesrv01")) + "'")
          == [],
          "a field map inside a python comment is not flagged  <-- pinned defect")
    check(scan_text("etl.py", long_line + "  # gdbfence: allow") == [],
          "the waiver covers the field map rule like every other content rule")
    check(removable_paths(scan_text("etl.py", long_line)) == [],
          "a field map is NOT offered to filter-repo, you edit the line")
    # Two characterisation tests, not wishes. The README names both under Limits.
    split = ("fm = ('NAME \"NAME\" true true false 50 Text 0 0,First,#,'" + chr(10)
             + "      '" + unc("filesrv01") + ",NAME,0,49;ID \"ID\" true true "
             "false 4 Long 0 0,First,#,'" + chr(10)
             + "      '" + unc("filesrv02") + ",ID,0,49')")
    f = scan_text("etl.py", split)
    check(len(f) == 2 and "field map" not in f[0].message + f[1].message,
          "a field map split across source lines is judged line by line by the "
          "ordinary rules")
    check(scan_text("etl.py", 'tbx = os.path.join(root, "ArcToolbox", '
                              '"Toolboxes", "x.tbx")') == [],
          "an install path assembled from separate pieces is not seen")
    check(path_root(" 'roads_lyr' ") is None and path_root("C:/x") == "C:/",  # gdbfence: allow
          "a portable input path has no root, a drive letter is its own root")

    # ---- prose in python source is documentation, not a hardcoded path
    check(scan_text("a.py", "# look for C:" + chr(92) + " helps nobody") == [],
          "a drive letter inside a python comment is not flagged  <-- pinned defect")
    check(scan_text("a.py", '"""A docstring naming C:/Users/jdoe."""') == [],  # gdbfence: allow
          "a drive letter inside a module docstring is not flagged")
    check(codes(scan_text("a.py", 'ws = "C:/gis/staging"  # the real defect'))  # gdbfence: allow
          == [NON_PORTABLE_PATH],
          "a drive letter in an assignment is still flagged next to a comment")
    check(codes(scan_text("a.py", 'def f():' + chr(10) + '    """doc C:/x"""'  # gdbfence: allow
                          + chr(10) + '    p = "D:/y"')) == [NON_PORTABLE_PATH],  # gdbfence: allow
          "a function docstring is skipped while its body is still scanned")
    check(scan_text("a.py", "x = (") == [],
          "unparseable python does not raise")
    check(codes(scan_text("a.py", 'x = (' + chr(10) + 'ws = "C:/gis"'))  # gdbfence: allow
          == [NON_PORTABLE_PATH],
          "unparseable python falls back to a raw scan")
    check(codes(scan_text("notes.md", "see C:/Users/jdoe")) == [NON_PORTABLE_PATH],  # gdbfence: allow
          "a non-python file is not prose-stripped")
    # A form feed splits str.splitlines() but not the stripper, which shifted
    # the waiver comment onto the line above and blessed a real hardcoded path.
    ff = scan_text("a.py", 'a = 1' + chr(12) + 'b = "C:/x"' + chr(10)  # gdbfence: allow
                   + 'c = 2  # gdbfence: allow')
    check(codes(ff) == [NON_PORTABLE_PATH] and "line 1 " in ff[0].message,
          "a form feed does not move a waiver onto the line above  <-- pinned defect")

    # ---- the inline waiver
    check(codes(scan_text("a.py", 'ws = "C:/gis"')) == [NON_PORTABLE_PATH],  # gdbfence: allow
          "a hardcoded workspace is flagged without a waiver")
    check(scan_text("a.py", 'ws = "C:/gis"  # gdbfence: allow') == [],  # gdbfence: allow
          "the waiver is read from the original line, not the stripped one  <-- pinned defect")
    check(scan_text("notes.md", "see C:/Users/x  gdbfence: allow") == [],  # gdbfence: allow
          "the waiver works in a non-python file too")
    check(codes(scan_text("a.py", 'a = "C:/x"' + chr(10)  # gdbfence: allow
                          + 'b = "D:/y"  # gdbfence: allow'))  # gdbfence: allow
          == [NON_PORTABLE_PATH],
          "the waiver applies only to its own line")
    # The waiver is a licence to hold a path, so anyone editing the file can
    # write one. It must not be reachable from data the file merely CONTAINS.
    check(codes(scan_text("a.py", 'ws = "C:/gis"; note = "gdbfence: allow"'))  # gdbfence: allow
          == [NON_PORTABLE_PATH],
          "the marker inside a STRING does not waive the real path beside it  <-- pinned defect")
    check(codes(scan_text("a.py", 'ws = "C:/gis"  # gdbfence: allow me'))  # gdbfence: allow
          == [], "the marker in a real comment on that line still waives it")
    check(codes(scan_text("a.pyt", 'ws = "C:/gis"; n = "gdbfence: allow"'))  # gdbfence: allow
          == [NON_PORTABLE_PATH],
          "a .pyt toolbox is prose-stripped and spoof-proof the same way")
    check(codes(scan_text("a.py", 'x = (' + chr(10)
                          + 'ws = "C:/gis"; n = "gdbfence: allow"'))  # gdbfence: allow
          == [], "unparseable python has no comment syntax to trust, so the raw "
                 "line waives")
    code_view, prose_view = strip_python_prose('ws = "C:/x"  # why')  # gdbfence: allow
    check("C:/x" in code_view and "why" not in code_view,  # gdbfence: allow
          "the code view keeps the code and loses the comment")
    check("why" in prose_view and "C:/x" not in prose_view,  # gdbfence: allow
          "the prose view keeps the comment and loses the code")
    check(len(code_view) == len(prose_view) == len('ws = "C:/x"  # why'),  # gdbfence: allow
          "both views keep every offset, so line numbers still mean something")

    # ---- sizes in and out
    check(parse_size("10MB") == 10000000, "10MB parses to ten million bytes")
    check(parse_size("500kB") == 500000, "500kB parses")
    check(parse_size("2.5M") == 2500000, "a fractional size parses")
    check(parse_size("4096") == 4096, "a bare byte count parses")
    check(human_size(139740000) == "139.7 MB", "139740000 bytes reads as 139.7 MB")
    check(human_size(411000) == "411.0 kB", "411000 bytes reads as 411.0 kB")
    check(human_size(12) == "12 B", "a tiny size stays in bytes")

    # ---- the remedy is printed, never run
    check(filter_repo_command(["data/parcels.gdb"])
          == "git filter-repo --invert-paths --force --path data/parcels.gdb",
          "the filter-repo command names the .gdb directory, not its files")
    check("--path a --path b" in filter_repo_command(["b", "a", "b"]),
          "repeated paths are de-duplicated and sorted into one command")
    check(filter_repo_command(["GIS Data/tax parcels.gdb"])
          == 'git filter-repo --invert-paths --force '
             '--path "GIS Data/tax parcels.gdb"',
          "a path with a space is quoted into ONE argument  <-- pinned defect")
    check(quote_path("data/parcels.gdb") == "data/parcels.gdb",
          "a plain path is left unquoted")
    check(quote_path("data/a&b.gdb") == '"data/a&b.gdb"',
          "an ampersand is quoted, it ends the line in cmd.exe otherwise")
    raises(lambda: filter_repo_command([]),
           "nothing to remove prints no command at all  <-- pinned defect")
    raises(lambda: quote_path('data/say "hi".gdb'),
           "a path holding a double quote is refused, not mis-quoted")
    check(removable_paths(audit(gdb)) == ["data/parcels.gdb"],
          "a bloated .gdb is offered to filter-repo once, not 340 times")
    check(removable_paths(audit(part)) == [],
          "an incomplete shapefile is NOT offered to filter-repo, you add the .prj")
    check(removable_paths(scan_text("a.lyrx", 'p = "C:/gis"')) == [],  # gdbfence: allow
          "a hard-coded drive letter is NOT offered to filter-repo, you edit the line")

    # ---- input validation
    raises(lambda: normalize(None), "a null path raises")
    raises(lambda: audit([("a.tif", -1)]), "a negative size raises")
    raises(lambda: audit([("a.tif", None)]), "a null size raises")
    raises(lambda: audit([("a.tif", 1)], max_dataset_size=-1),
           "a negative --max-dataset-size raises")
    raises(lambda: audit([("a.tif", 1)], per_file_limit=-1),
           "a negative per-file limit raises")
    raises(lambda: parse_size("ten megabytes"), "an unreadable size raises")

    # ---- rendering
    check(describe([])[-1] == "VERDICT: CLEAN", "no findings renders CLEAN")
    check(describe(audit(gdb))[-1] == "VERDICT: REFUSE",
          "findings render REFUSE last")
    check(repr(Finding(BIG_DATASET, "data/parcels.gdb", "m"))
          == "Finding(BIG_DATASET, 'data/parcels.gdb')",
          "a finding reprs as its code and its path")

    # ---- argument handling. GDBFENCE_MAX_DATASET_SIZE is taken out of the
    # environment first: it supplies the default for --max-dataset-size, so a
    # developer who exports it once used to see this self-test fail.
    os.environ["GDBFENCE_MAX_DATASET_SIZE"] = "7MB"
    saved_env = os.environ.pop("GDBFENCE_MAX_DATASET_SIZE", None)
    try:
        a = _parse([])
        check(a.apply is False, "--apply defaults to OFF")
        check(a.install is False, "--install defaults to OFF")
        check(a.staged is False, "--staged defaults to OFF")
        check(a.no_history is False,
              "the read-only history check is ON by default")
        check(a.max_dataset_size == DEFAULT_MAX_DATASET_SIZE,
              "--max-dataset-size defaults to the configured value")
        check(a.ignore == [], "--ignore defaults to empty")
        check(_parse(["--self-test"]).self_test, "--self-test parses")
        check(_parse(["--staged"]).staged is True, "--staged is read")
        check(_parse(["--max-dataset-size", "1MB"]).max_dataset_size == 1000000,
              "--max-dataset-size is read and parsed")
        check(_parse(["--ignore", "vendor/*", "--ignore", "*.tif"]).ignore
              == ["vendor/*", "*.tif"], "--ignore is read and repeatable")
        check(_parse(["data", "layers"]).paths == ["data", "layers"],
              "bare paths are read")
        check(_parse(["--install", "--apply"]).apply is True, "--apply is read")
        check(_parse(["--no-history"]).no_history is True, "--no-history is read")
        # A unique prefix of --apply must be refused, not read as --apply: an
        # abbreviation that writes the hook is a write nobody typed.
        real_stderr, sys.stderr = sys.stderr, io.StringIO()
        prefix_exit = None
        try:
            try:
                _parse(["--install", "--ap"])
            except SystemExit as exc:
                prefix_exit = exc.code
        finally:
            sys.stderr = real_stderr
        check(prefix_exit == 2,
              "a unique prefix of --apply is refused, not read as --apply  <-- pinned defect")

        os.environ["GDBFENCE_MAX_DATASET_SIZE"] = "25MB"
        check(_parse([]).max_dataset_size == 25000000,
              "GDBFENCE_MAX_DATASET_SIZE is read and parsed  <-- pinned defect")
        check(_parse(["--max-dataset-size", "1MB"]).max_dataset_size == 1000000,
              "the flag beats the environment variable")
        # argparse runs type= over the default as well, so an unreadable value
        # exported once is argparse's own usage error and not a traceback out of
        # a pre-commit hook.
        os.environ["GDBFENCE_MAX_DATASET_SIZE"] = "ten megabytes"
        real_stderr, sys.stderr = sys.stderr, io.StringIO()
        exit_code = None
        try:
            try:
                _parse([])
            except SystemExit as exc:
                exit_code = exc.code
        finally:
            sys.stderr = real_stderr
        check(exit_code == 2,
              "an unreadable GDBFENCE_MAX_DATASET_SIZE exits 2, not a traceback")
    finally:
        os.environ.pop("GDBFENCE_MAX_DATASET_SIZE", None)
        # ponytail: the self-test sets the variable itself just above, so the
        # False branch here is only taken by a hand edit. Coverage marks it.
        if saved_env is not None:
            os.environ["GDBFENCE_MAX_DATASET_SIZE"] = saved_env
    check(os.environ.get("GDBFENCE_MAX_DATASET_SIZE") == "7MB",
          "a developer's own GDBFENCE_MAX_DATASET_SIZE is put back afterwards")
    os.environ.pop("GDBFENCE_MAX_DATASET_SIZE", None)

    # ---- the exit codes, with stderr muted so the report stays readable
    real_stderr, sys.stderr = sys.stderr, io.StringIO()
    try:
        check(main([]) == 64, "no paths and no --staged is a usage error")
        check(main(["no-such-path-4f2a1c"]) == 64,
              "a path that does not exist is a usage error, not a clean "
              "pass  <-- pinned defect")
    finally:
        sys.stderr = real_stderr

    # ---- the hook text it would install
    # ---- the hook must name an interpreter that exists on the host
    check("exec 'python3' " in hook_script("t.py", executable="python3"),
          "the hook execs the interpreter it was given")
    check("exec python " not in hook_script("t.py", executable="python3"),
          "the hook never execs a bare python, absent on a stock Ubuntu  <-- pinned defect")
    check(hook_interpreter("") == "python3",
          "an empty sys.executable falls back to python3, not to python")
    check(hook_interpreter("/usr/bin/python3.12") == "/usr/bin/python3.12",
          "an explicit interpreter is used as given")
    check("'C:" + chr(92) + "Program Files" + chr(92) + "py.exe'"
          in hook_script("t.py", executable="C:" + chr(92) + "Program Files" + chr(92) + "py.exe"),
          "an interpreter path holding a space is quoted for /bin/sh")
    check(sh_quote("it's") == "'it'" + chr(92) + "''s'",
          "a single quote inside a path is escaped for /bin/sh")
    check("entry: python3 t.py --staged" in precommit_entry("t.py", executable="python3"),
          "the pre-commit entry names the same interpreter")

    def entry_words(executable):
        """What pre-commit runs: the entry value, YAML-unquoted, shlex-split."""
        line = [x for x in precommit_entry("gdbfence.py", executable).split(
            chr(10)) if "entry: " in x][0]
        value = line.split("entry: ", 1)[1]
        if value.startswith("'"):
            value = value[1:-1].replace("''", "'")
        return shlex.split(value)

    win_py = ("C:" + chr(92) + "Program Files" + chr(92) + "ArcGIS" + chr(92)
              + "Pro" + chr(92) + "bin" + chr(92) + "Python" + chr(92) + "envs"
              + chr(92) + "arcgispro-py3" + chr(92) + "python.exe")
    check(entry_words("python3") == ["python3", "gdbfence.py", "--staged"],
          "a plain interpreter name needs no quoting at all")
    check(entry_words(win_py) == ["C:/Program Files/ArcGIS/Pro/bin/Python/envs/"  # gdbfence: allow
                                  "arcgispro-py3/python.exe", "gdbfence.py",
                                  "--staged"],
          "the pre-commit entry keeps an interpreter path with spaces as ONE "
          "word when pre-commit splits it  <-- pinned defect")
    check([x for x in precommit_entry("gdbfence.py", win_py).split(chr(10))
           if "entry: " in x][0].startswith("        entry: '\"C:/Program Files/"),  # gdbfence: allow
          "and the quoted entry is a YAML single-quoted scalar, since a plain "
          "scalar cannot start with a quote  <-- pinned defect")
    check(entry_words("/opt/it's \"x\"/python3")
          == ["/opt/it's \"x\"/python3", "gdbfence.py", "--staged"],
          "and a path holding both kinds of quote survives the round trip")

    check(hook_script("gdbfence.py").startswith("#!/bin/sh"),
          "the git hook is a shell script")
    check("--staged" in hook_script("gdbfence.py"),
          "the git hook runs the tool against the staged files")
    check("language: system" in precommit_entry("gdbfence.py"),
          "the pre-commit entry needs no install step")

    # ---- the harness itself. A check() that cannot record a failure would
    # report every defect below as a pass, which is the one failure no other
    # assertion here could ever see. Three deliberate failures are recorded
    # against a scratch mark and then taken back off the tally.
    quiet = sys.stdout
    sys.stdout = io.StringIO()
    mark = len(failed)
    try:
        check(False, "probe: a false condition must be recorded as a failure")
        raises(lambda: None, "probe: a call that raises nothing must fail")
        raises(lambda: [][0], "probe: the wrong exception must fail")
    finally:
        sys.stdout = quiet
    probe = failed[mark:]
    del failed[mark:]
    check(len(probe) == 3,
          "check() and raises() really do record a failure  <-- pinned defect")
    check("no error raised" in probe[1] and "wrong exception" in probe[2],
          "and say which way the call under test went wrong")

    # ---- the environment. Taken out at the top of the run, put back at the end.
    os.environ["GIT_DIR"] = os.path.join(os.getcwd(), "no-such-git-dir")
    taken = take_env()
    check("GIT_DIR" not in os.environ and list(taken) == ["GIT_DIR"],
          "a GIT_DIR from the caller is taken out before any git step runs, so "
          "the fixture repository is never the caller's  <-- pinned defect")

    # ---- the io layer, against a real temporary git repository.
    #
    # Everything above this line is pure. Everything below writes to a
    # temporary directory and runs git, because the parts that had never run
    # were exactly the parts that do: the hook it installs, the read from the
    # index, and the history check that prints the filter-repo remedy. A remedy
    # that has never been printed against a repository which really carries a
    # geodatabase has not been tested.
    def run(args, cwd=None):
        """A command's (returncode, combined output). Drives git and gdbfence."""
        proc = subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT)
        out = proc.communicate()[0]
        return proc.returncode, out.decode("utf-8", "replace")

    def capture(fn):
        """(what fn returned, everything it printed to either stream)."""
        buf = io.StringIO()
        real_out, real_err = sys.stdout, sys.stderr
        sys.stdout = sys.stderr = buf
        try:
            result = fn()
        finally:
            sys.stdout, sys.stderr = real_out, real_err
        return result, buf.getvalue()

    def write(path, data):
        parent = os.path.dirname(path)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent)
        with open(path, "wb") as fh:
            fh.write(data)

    def read(path):
        with open(path, "rb") as fh:
            return fh.read().decode("utf-8", "replace")

    me = os.path.abspath(__file__)
    tmp = tempfile.mkdtemp(prefix="gdbfence-selftest-")
    here = os.getcwd()

    def new_repo(name):
        path = os.path.join(tmp, name)
        os.makedirs(path)
        for cmd in (["init", "-q", "."],
                    ["config", "user.email", "selftest@example.org"],
                    ["config", "user.name", "gdbfence self-test"],
                    ["config", "commit.gpgsign", "false"],
                    ["config", "core.autocrlf", "false"]):
            run(["git"] + cmd, cwd=path)
        return path

    try:
        # ---- the git wrapper
        check(git(["--version"]) is not None,
              "git is on PATH, which every assertion below this line needs")
        check(git(["cat-file", "-s", "no-such-object-9c1f"], cwd=tmp) is None,
              "a git command that fails returns None instead of raising")
        check(git(["--version"], cwd=os.path.join(tmp, "no-such-dir")) is None,
              "git refused a directory that does not exist returns None too")

        # ---- reading documents off disk
        docs = os.path.join(tmp, "docs")
        lyrx = os.path.join(docs, "layer.lyrx")
        write(lyrx, b'{"w": "DATABASE=C:/GIS/parcels.gdb"}')  # gdbfence: allow
        check(codes(scan_text("layer.lyrx",
                              document_text(lyrx, os.path.getsize(lyrx))))
              == [NON_PORTABLE_PATH],
              "a .lyrx really on disk is read and its drive letter found")

        # TEXT_READ_LIMIT. The fixture carries a drive letter on its first line,
        # so a file that WAS read cannot be mistaken for one that was skipped.
        over = os.path.join(docs, "over.json")
        payload = b'{"w": "C:/GIS/parcels.gdb"}\n'  # gdbfence: allow
        write(over, payload + b" " * (TEXT_READ_LIMIT + 1 - len(payload)))
        check(os.path.getsize(over) == TEXT_READ_LIMIT + 1,
              "the oversize fixture is one byte over TEXT_READ_LIMIT")
        check(document_text(over, os.path.getsize(over)) is None,
              "a document over TEXT_READ_LIMIT is skipped, never read")
        check(document_text(over, TEXT_READ_LIMIT) is not None,
              "the SIZE is what skipped it: the same file under the limit is read")

        check(document_text(os.path.join(docs, "a.gdbtable"), 10) is None,
              "a suffix that is not a document is never opened at all")

        # Every suffix the README claims is read, read off a real file.
        #
        # This list is written out LITERALLY rather than taken from
        # TEXT_SUFFIXES. Looping over the constant only ever tests the suffixes
        # that are already in it: deleting ".sql" from TEXT_SUFFIXES left this
        # block one assertion shorter and still green, while the README went on
        # promising that a .sql file is read. The promise is the fixture.
        promised = (".lyrx", ".mapx", ".json", ".py", ".pyt", ".yml", ".xml",
                    ".sql")
        check([e for e in promised if e not in TEXT_SUFFIXES] == [],
              "every suffix the README names is one the tool really opens")
        for ext in TEXT_SUFFIXES:
            probe = os.path.join(tmp, "suffixes", "probe" + ext)
            write(probe, b'{"w": "C:/GIS/parcels.gdb"}')  # gdbfence: allow
            check(codes(scan_text(probe,
                                  document_text(probe, os.path.getsize(probe))))
                  == [NON_PORTABLE_PATH],
                  "a %s document is read and its drive letter found" % ext)
        bom = os.path.join(tmp, "unread", "bom.txt")
        write(bom, bytes(bytearray([0xEF, 0xBB, 0xBF, 92, 92])) + b"srv"
              + bytes(bytearray([92])) + b"x")
        check(codes(scan_text("bom.txt",
                              document_text(bom, os.path.getsize(bom))))
              == [NON_PORTABLE_PATH],
              "a UNC path on the first line of a file with a UTF-8 byte order "
              "mark is seen  <-- pinned defect")
        check(document_text(os.path.join(docs, "no-such-file.json"), 10) is None,
              "a document that cannot be opened is skipped, not fatal")
        # ... but not silently. A directory named like a document is the
        # platform-neutral way to make open() fail, since chmod 000 does nothing
        # on Windows.
        unread = os.path.join(tmp, "unread", "dir.json")
        os.makedirs(unread)
        skipped = []
        check(document_text(unread, 10, unreadable=skipped) is None
              and skipped == [unread],
              "a document that cannot be opened is also reported as unreadable  <-- pinned defect")
        skipped = []
        document_text(over, os.path.getsize(over), unreadable=skipped)
        document_text(os.path.join(docs, "a.gdbtable"), 10, unreadable=skipped)
        binary = os.path.join(tmp, "unread", "nul.json")
        write(binary, b"\x00\x01")
        document_text(binary, 2, unreadable=skipped)
        check(skipped == [],
              "files skipped on purpose, too big, not a document or binary, "
              "are not counted as unreadable")

        def denied_walker(top, onerror):
            onerror(OSError(13, "denied", top))
            return iter(())

        skipped = []
        check(walk_entries(["locked-folder"], skipped, denied_walker) == []
              and skipped == ["locked-folder"],
              "a folder the walk cannot enter is reported as unreadable  <-- pinned defect")

        # Binary. A .gdbtable renamed to .json, or a CIM file saved by a tool
        # that wrote UTF-16, must not end the whole audit with a traceback.
        write(os.path.join(docs, "nul.json"), b"\x00\x01\x02 C:/GIS")  # gdbfence: allow
        check(document_text(os.path.join(docs, "nul.json"), 12) is None,
              "a document holding a NUL byte is binary and is skipped")
        broken = os.path.join(docs, "broken.json")
        write(broken, b'{"w": "\xff\xfe C:/GIS/parcels.gdb"}')  # gdbfence: allow
        text = document_text(broken, os.path.getsize(broken))
        check(text is not None,
              "bytes that are not valid UTF-8 are decoded, not fatal  <-- pinned defect")
        check(codes(scan_text("broken.json", text)) == [NON_PORTABLE_PATH],
              "and the drive letter inside them is still found")

        # ---- walking paths on disk
        found = dict((normalize(p), s) for p, s in walk_entries([docs]))
        check(len(found) == 4, "walking a directory finds every file under it")
        check(found[normalize(over)] == TEXT_READ_LIMIT + 1,
              "each walked file carries its real size on disk")
        check(walk_entries([over]) == [(over, TEXT_READ_LIMIT + 1)],
              "a file argument is measured directly, not walked")

        # A file the platform lists but cannot measure. Windows strips a
        # trailing space off a path, so a file created as "trailing " through
        # the \\?\ prefix is listed by os.walk and then not found by
        # os.path.getsize. One unreadable file must not take the audit down
        # with it, and it must not be counted as a zero either.
        # ponytail: one branch per platform, so each host's coverage run marks
        # the other branch missed. The Linux run covers the else branch.
        if os.name == "nt":
            odd_dir = os.path.join(tmp, "odd")
            odd = os.path.join(odd_dir, "trailing ")
            write("\\\\?\\" + odd, b"12345")
            check(os.listdir(odd_dir) == ["trailing "],
                  "the fixture really is a file whose name ends in a space")
            check(walk_entries([odd_dir]) == [],
                  "a walked file the platform cannot stat is skipped, not fatal")
            skipped = []
            walk_entries([odd_dir], skipped)
            check(skipped == [odd],
                  "and is reported as unreadable, not forgotten  <-- pinned defect")
            os.remove("\\\\?\\" + odd)

        else:
            # The POSIX equivalent of a listed-but-unmeasurable file is a dangling
            # symlink: os.walk lists it, os.path.getsize raises on it. Running the
            # same pair of assertions on both hosts keeps the assertion COUNT equal,
            # so the number the README quotes is true everywhere.
            odd_dir = os.path.join(tmp, 'odd')
            os.makedirs(odd_dir)
            odd = os.path.join(odd_dir, 'dangling')
            os.symlink(os.path.join(tmp, 'no-such-target'), odd)
            check(os.listdir(odd_dir) == ['dangling'],
                  'the fixture really is a file the walker lists')
            check(walk_entries([odd_dir]) == [],
                  'a walked file the platform cannot stat is skipped, not fatal')
            skipped = []
            walk_entries([odd_dir], skipped)
            check(skipped == [odd],
                  'and is reported as unreadable, not forgotten  <-- pinned defect')
            os.remove(odd)
        rc, out = capture(lambda: main([docs, "--no-history"]))
        check(rc == 1, "auditing that directory refuses it")
        check("layer.lyrx" in out and "broken.json" in out,
              "both readable documents are reported by path")
        check("over.json" not in out,
              "the document over the read limit is skipped end to end, and its "
              "drive letter never reaches the report  <-- pinned defect")

        # ---- a repository that really carries a geodatabase in its history
        repo = new_repo("repo")
        os.chdir(repo)
        gdb_dir = os.path.join(repo, "data", "parcels.gdb")
        for i in range(8):
            write(os.path.join(gdb_dir, "a%08d.gdbtable" % i), b"\x00" * 300000)
        write(os.path.join(repo, "notes.txt"), b"a clean file\n")
        run(["git", "add", "-A"], cwd=repo)
        rc, out = run(["git", "commit", "-qm", "add the geodatabase"], cwd=repo)
        check(rc == 0, "the fixture repository has a geodatabase in its history")
        check(in_history("data/parcels.gdb"),
              "the history check finds a dataset that was really committed")
        check(not in_history("data/never-committed.gdb"),
              "and does not invent one that never was")

        check([normalize(p) for p, _s in walk_entries([repo])
               if "/.git/" in normalize(p)] == [],
              "walking a repository never descends into .git")

        rc, out = capture(lambda: main(["data", "--max-dataset-size", "1MB"]))
        check(rc == 1, "a geodatabase on the command line is refused, exit 1")
        check("NEVER_COMMIT  data/parcels.gdb" in out,
              "the finding names the .gdb, not the 8 files inside it")
        check("2.4 MB" in out and "over the 1.0 MB limit" in out,
              "--max-dataset-size is read end to end and the total reported")
        check("under the 512.0 kB per-file rule" in out,
              "and the per-file rule every one of those files passed is named")
        check("git filter-repo --invert-paths --force --path data/parcels.gdb"
              in out,
              "the remedy for a dataset already in history is printed in full")
        check("re-clone" in out,
              "with the warning that every collaborator must re-clone")
        check(os.path.isdir(gdb_dir) and len(os.listdir(gdb_dir)) == 8,
              "the remedy is PRINTED, never run: the .gdb is untouched  <-- pinned defect")
        rc, log = run(["git", "log", "--oneline"], cwd=repo)
        check("add the geodatabase" in log,
              "and the history it offered to rewrite is untouched  <-- pinned defect")

        rc, out = capture(
            lambda: main(["data", "--max-dataset-size", "1MB", "--no-history"]))
        check(rc == 1 and "NEVER_COMMIT" in out,
              "--no-history still reports the finding")
        check("filter-repo" not in out,
              "--no-history skips the history check, so no remedy is printed")

        rc, out = capture(lambda: main(["data", "--max-dataset-size", "1MB",
                                        "--ignore", "data/*"]))
        check(rc == 0 and "VERDICT: CLEAN" in out,
              "--ignore GLOB drops a walked directory end to end, windows "
              "separators and all")

        # A dataset that is refused but was never committed has nothing for
        # filter-repo to take out, so the remedy must stay off the screen.
        write(os.path.join(repo, "staging", "new.gdb", "a.gdbtable"),
              b"\x00" * 10)
        rc, out = capture(lambda: main(["staging"]))
        check(rc == 1 and "NEVER_COMMIT" in out,
              "a geodatabase that was never committed is still refused")
        check("filter-repo" not in out,
              "but no history remedy is printed for a path git never saw  <-- pinned defect")

        # A shapefile set over the limit and already in a commit. Its dataset
        # key is the stem, which git has never heard of, so the remedy used to
        # be dropped in silence for this one shape.
        for ext in (".shp", ".dbf", ".shx", ".prj"):
            write(os.path.join(repo, "shpdata", "roads" + ext), b"\x00" * 600000)
        run(["git", "add", "-A"], cwd=repo)
        rc, out = run(["git", "commit", "-qm", "add the shapefile"], cwd=repo)
        rc, out = capture(lambda: main(["shpdata", "--max-dataset-size", "1MB"]))
        check(rc == 1 and "BIG_DATASET  shpdata/roads" in out,
              "an oversize shapefile set is refused as one dataset")
        check("git filter-repo --invert-paths --force --path shpdata/roads.dbf "
              "--path shpdata/roads.prj --path shpdata/roads.shp "
              "--path shpdata/roads.shx" in out,
              "and the remedy for a shapefile already in history is printed, "
              "member file by member file  <-- pinned defect")

        check(capture(lambda: main([me, "--no-history"]))[0] == 0,
              "gdbfence scans its own source clean  <-- pinned defect")

        # Both one-machine path rules, end to end, from a script on disk.
        etl = os.path.join(tmp, "scripts", "nightly_append.py")
        write(etl, (env_line + chr(10) + long_line + chr(10)).encode("ascii"))
        rc, out = capture(lambda: main([etl, "--no-history"]))
        check(rc == 1 and "line 1 holds the ArcGIS install-tree path" in out,
              "a script on disk with an install-tree AddToolbox is refused")
        check("line 2 holds a field map with 56 input path(s)" in out,
              "and its 4,000-character field map is counted in the same run")

        # ---- --staged reads the index, not the working tree
        staged_lyrx = os.path.join(repo, "layer.lyrx")
        dirty = b'{"w": "DATABASE=C:/GIS/parcels.gdb"}'  # gdbfence: allow
        clean = b'{"w": "DATABASE=./parcels.gdb"}'
        write(staged_lyrx, dirty)
        run(["git", "add", "layer.lyrx"], cwd=repo)
        write(staged_lyrx, clean)
        check(scan_text("layer.lyrx", read(staged_lyrx)) == [],
              "the working copy on disk is clean by the time the hook runs")
        rc, out = capture(lambda: main(["--staged", "--no-history"]))
        check(rc == 1 and "NON_PORTABLE_PATH  layer.lyrx" in out,
              "--staged reads the INDEX, so fixing the file afterwards does not "
              "get the staged drive letter past the hook  <-- pinned defect")
        sizes = dict(staged_entries())
        check(sizes.get("layer.lyrx") == len(dirty) != os.path.getsize(staged_lyrx),
              "the staged SIZE comes from the index as well, not from disk")

        # An index entry git cannot size: a gitlink whose commit this repository
        # does not have. Dropping it would drop a whole dataset out of the audit
        # in silence, so the working tree answers instead.
        run(["git", "update-index", "--add", "--cacheinfo",
             "160000,0123456789012345678901234567890123456789,sub"], cwd=repo)
        write(os.path.join(repo, "sub"), b"12345")
        check(dict(staged_entries()).get("sub") == 5,
              "an index entry git cannot size falls back to the size on disk")
        run(["git", "update-index", "--add", "--cacheinfo",
             "160000,0123456789012345678901234567890123456789,ghost"], cwd=repo)
        check("ghost" not in dict(staged_entries()),
              "an entry git cannot size with nothing on disk either is dropped, "
              "not guessed at")
        run(["git", "update-index", "--force-remove", "sub"], cwd=repo)
        run(["git", "update-index", "--force-remove", "ghost"], cwd=repo)
        os.remove(os.path.join(repo, "sub"))

        # ---- git is not there to be had
        #
        # When TMPDIR sits inside a work tree, git walks up from the temporary
        # directory and finds THAT repository, so "outside a repository" was a
        # repository, and --install --apply wrote a hook into it. The ceiling
        # stops the walk at the fixture. The decoy stands in for the work tree.
        decoy = new_repo("decoy")
        plain = os.path.join(decoy, "plain")
        os.makedirs(plain)
        check(git(["rev-parse", "--git-dir"], cwd=plain) is not None,
              "the fixture really sits inside an outer repository")
        os.environ["GIT_CEILING_DIRECTORIES"] = decoy
        check(git(["rev-parse", "--git-dir"], cwd=plain) is None,
              "GIT_CEILING_DIRECTORIES stops the walk at the fixture  <-- pinned defect")
        os.chdir(plain)
        check(staged_entries() is None,
              "staged_entries outside a repository returns None, not an empty "
              "list that would read as CLEAN  <-- pinned defect")
        rc, out = capture(lambda: main(["--staged"]))
        check(rc == 2, "--staged outside a repository exits 2, not 0")
        check("git could not list staged files" in out, "and says why")
        rc, out = capture(lambda: install("gdbfence.py", True))
        check(rc == 2, "--install outside a repository exits 2")
        check("language: system" in out,
              "and still prints the pre-commit entry, which needs no repository")
        check(not os.path.exists(os.path.join(decoy, ".git", "hooks",
                                              "pre-commit")),
              "and writes no hook into the repository around it  <-- pinned defect")
        os.environ.pop("GIT_CEILING_DIRECTORIES", None)

        # ---- --install
        hookrepo = new_repo("hookrepo")
        os.chdir(hookrepo)
        hook = os.path.join(hookrepo, ".git", "hooks", "pre-commit")
        rc, out = capture(lambda: main(["--install"]))
        check(rc == 0 and not os.path.exists(hook),
              "--install without --apply writes NOTHING  <-- pinned defect")
        check("Re-run with --apply" in out,
              "it names the file it would write and how to write it")
        rc, out = capture(lambda: install("gdbfence.py", True))
        check(rc == 0 and os.path.isfile(hook), "--install --apply writes the hook")
        check(read(hook) == hook_script("gdbfence.py"),
              "the hook on disk is byte for byte the text printed, with no CRLF "
              "that a /bin/sh would hand to python as a flag  <-- pinned defect")
        rc, out = capture(lambda: install("gdbfence.py", True))
        check(rc == 2 and read(hook) == hook_script("gdbfence.py"),
              "a second --apply refuses to overwrite the hook and changes nothing")
        check("Refusing to overwrite" in out, "and names the file it left alone")
        check(sh_quote(hook_interpreter()) in out and " python gdbfence" not in out,
              "and the line it tells you to add names the interpreter, never a "
              "bare python  <-- pinned defect")

        badrepo = new_repo("badrepo")
        os.chdir(badrepo)
        shutil.rmtree(os.path.join(badrepo, ".git", "hooks"))
        write(os.path.join(badrepo, ".git", "hooks"), b"not a directory\n")
        rc, out = capture(lambda: install("gdbfence.py", True))
        check(rc == 2, "a hooks path that is not a directory exits 2, not a "
                       "traceback")
        check("could not write" in out, "and names the file it could not write")

        # ---- a staged document git cannot read back. A gitlink whose commit this
        # repository lacks passes the staged listing and fails git show, which
        # is how a document that cannot be read looks from the index.
        unrepo = new_repo("unrepo")
        os.chdir(unrepo)
        write(os.path.join(unrepo, "ghost.json"), b"{}")
        run(["git", "update-index", "--add", "--cacheinfo",
             "160000,0123456789012345678901234567890123456789,ghost.json"],
            cwd=unrepo)
        rc, out = capture(lambda: main(["--staged", "--no-history"]))
        check(rc == 2 and "VERDICT: UNKNOWN" in out and "ghost.json" in out
              and "VERDICT: CLEAN" not in out,
              "a staged document that cannot be read is not a clean pass, exit "
              "2  <-- pinned defect")
        for i in range(5):
            run(["git", "update-index", "--add", "--cacheinfo",
                 "160000,0123456789012345678901234567890123456789,g%d.json" % i],
                cwd=unrepo)
            write(os.path.join(unrepo, "g%d.json" % i), b"{}")
        write(os.path.join(unrepo, "layer.lyrx"), dirty)
        run(["git", "add", "layer.lyrx"], cwd=unrepo)
        rc, out = capture(lambda: main(["--staged", "--no-history"]))
        check(rc == 1 and "NON_PORTABLE_PATH  layer.lyrx" in out
              and "could not be read" in out,
              "findings still refuse with exit 1, and the unread file is named too")
        check("and 1 more" in out,
              "a long list of unread files is cut at five, and says how many "
              "more there are")

        # ---- the installed hook, against real commits
        os.chdir(hookrepo)
        shutil.copy(me, os.path.join(hookrepo, "gdbfence.py"))
        write(os.path.join(hookrepo, "data", "parcels.gdb", "a.gdbtable"),
              b"\x00" * 1000)
        run(["git", "add", "-A"], cwd=hookrepo)
        rc, out = run(["git", "commit", "-m", "stage a geodatabase"],
                      cwd=hookrepo)
        check(rc != 0, "the installed hook REFUSES a commit carrying a .gdb")
        check("NEVER_COMMIT  data/parcels.gdb" in out,
              "and the refusal is gdbfence's finding, not a broken hook  <-- pinned defect")
        rc, log = run(["git", "log", "--oneline"], cwd=hookrepo)
        check("stage a geodatabase" not in log, "so the commit does not exist")

        run(["git", "reset", "-q"], cwd=hookrepo)
        write(os.path.join(hookrepo, "notes.txt"), b"a clean file\n")
        run(["git", "add", "notes.txt"], cwd=hookrepo)
        rc, out = run(["git", "commit", "-m", "a clean commit"], cwd=hookrepo)
        check(rc == 0, "the same hook lets a clean commit through  <-- pinned defect")
        check("VERDICT: CLEAN" in out,
              "having really run and found nothing, not having been skipped")
    finally:
        os.chdir(here)
        # git writes its objects read-only, and Windows refuses to unlink a
        # read-only file, so rmtree alone leaves the whole fixture repository
        # behind. Every self-test run would leak a few megabytes of temporary
        # directory, which is a poor advertisement for a tool about disk bloat.
        for root, _dirs, names in os.walk(tmp):
            for name in names:
                target = os.path.join(root, name)
                # A dangling symlink has no target to chmod, and os.walk lists it
                # among the names. Letting that raise took the whole teardown down
                # and leaked the fixture directory.
                # ponytail: the self-test removes its own symlink first, so
                # this skip is reached only when an assertion above fails.
                if os.path.islink(target) or not os.path.exists(target):
                    continue
                os.chmod(target, 0o600)
        shutil.rmtree(tmp, ignore_errors=True)
        check(not os.path.isdir(tmp),
              "the self-test leaves no temporary directory behind  <-- pinned defect")
        take_env()
        os.environ.update(held)
        check(dict((k, v) for k, v in os.environ.items()
                   if k.startswith("GIT_") or k == "GDBFENCE_MAX_DATASET_SIZE")
              == held,
              "the caller's own GIT_ and GDBFENCE_ variables are put back "
              "exactly  <-- pinned defect")

    print("-" * 68)
    total = passed[0] + len(failed)
    # ponytail: reached only by a failing run. The harness probe above proves
    # check() records failures; a green run cannot also take this branch.
    if failed:
        print("%d assertions, %d failed" % (total, len(failed)))
        for f in failed:
            print("  FAILED: %s" % f)
        return 1
    print("%d assertions, 0 failed" % total)
    return 0


# ----------------------------------------------------------------------- cli

def _parse(argv):
    ap = argparse.ArgumentParser(
        prog="gdbfence.py",
        description="Refuse the commit that puts a File Geodatabase, a "
                    "shapefile missing its .prj, or a path that exists on one machine "
                    "only into git.",
        epilog="Nothing is written without --apply, and the filter-repo "
               "command is printed, never run.",
        allow_abbrev=False,
    )
    ap.add_argument("paths", nargs="*", help="files or directories to audit")
    ap.add_argument("--staged", action="store_true",
                    help="audit git's staged file list instead of PATHS")
    ap.add_argument("--max-dataset-size", dest="max_dataset_size",
                    type=parse_size,
                    default=os.environ.get("GDBFENCE_MAX_DATASET_SIZE",
                                           DEFAULT_MAX_DATASET_SIZE),
                    help="largest allowed total for ONE dataset, summed over a "
                         ".gdb directory or a shapefile sidecar set "
                         "(default 10MB). Env: GDBFENCE_MAX_DATASET_SIZE")
    ap.add_argument("--ignore", action="append", default=[], metavar="GLOB",
                    help="skip paths matching this glob. Repeatable.")
    ap.add_argument("--no-history", dest="no_history", action="store_true",
                    help="skip the read-only git check for paths already in "
                         "history, which is what prints the filter-repo command")
    ap.add_argument("--install", action="store_true",
                    help="print the pre-commit-hooks entry and write a plain "
                         "git pre-commit hook. Needs --apply to write.")
    ap.add_argument("--apply", action="store_true",
                    help="write the hook file. Without this nothing is written.")
    ap.add_argument("--self-test", dest="self_test", action="store_true",
                    help="run the assertions and exit. The io half needs git")
    # argparse runs type= over a default that is still a string, so the value
    # from GDBFENCE_MAX_DATASET_SIZE goes through parse_size as well, and an
    # unreadable one is a usage error rather than a traceback.
    return ap.parse_args(argv)


def main(argv=None):
    args = _parse(sys.argv[1:] if argv is None else argv)

    if args.self_test:
        return self_test()

    if args.install:
        return install(os.path.basename(os.path.abspath(__file__)), args.apply)

    unreadable = []
    if args.staged:
        entries = staged_entries()
        if entries is None:
            print("error: git could not list staged files. Run this inside a "
                  "git repository, or pass paths instead.", file=sys.stderr)
            return 2
        source = "git's staged files"
    elif args.paths:
        # A path that does not exist is a usage error, not a clean audit. A
        # typo, or a data directory somebody renamed, would otherwise leave a
        # CI step reporting CLEAN over nothing at all, for as long as it takes
        # anyone to notice.
        missing = [p for p in args.paths if not os.path.exists(p)]
        if missing:
            print("error: no such file or directory: %s" % ", ".join(missing),
                  file=sys.stderr)
            return 64
        entries = walk_entries(args.paths, unreadable)
        source = "%d path(s) on the command line" % len(args.paths)
    else:
        print("error: pass paths to audit, or --staged. Use --self-test to "
              "verify the tool without a repository.", file=sys.stderr)
        return 64

    print("gdbfence: %d file(s) from %s" % (len(entries), source))
    findings = audit(entries, args.max_dataset_size, args.ignore)

    for path, size in entries:
        if ignored(path, args.ignore):
            continue
        text = document_text(path, size, args.staged, unreadable)
        if text is not None:
            findings.extend(scan_text(normalize(path), text))

    # A clean pass over files nobody could read is not a clean pass. Findings
    # that were made stand either way, so this only changes the empty case.
    if unreadable:
        shown = ", ".join(unreadable[:5])
        if len(unreadable) > 5:
            shown += ", and %d more" % (len(unreadable) - 5)
        print("error: %d file(s) or folder(s) could not be read, so they were "
              "not audited: %s" % (len(unreadable), shown), file=sys.stderr)

    if not findings:
        if unreadable:
            print("VERDICT: UNKNOWN, some files could not be read")
            return 2
        print("VERDICT: CLEAN")
        return 0

    print("")
    for line in describe(findings):
        print(line)

    # The remedy only helps for what is already committed, so ask git first.
    if not args.no_history:
        committed = [p for p in removable_paths(findings) if in_history(p)]
        if committed:
            print("")
            print("Already in history. This rewrites every commit, so read it "
                  "before you run it:")
            print("  %s" % filter_repo_command(committed))
            print("Every collaborator must re-clone afterwards.")

    return 1


# ponytail: the False branch is taken only when this file is imported, which
# a script run by coverage never does.
if __name__ == "__main__":
    sys.exit(main())
