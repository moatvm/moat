"""Lists the Debian packages in an image, for base-sources.sh. Runs in the image itself, which has Python.

    docker save IMAGE | packages.py PLATFORM...

Every layer is looked at, not only what the image looks like in the end: a package that a later layer replaces is still
passed on in the layer below. One line for each package: `package`, its name, version and architecture, its source and the
version of that. Then one for each source that something was built with and has parts of, with the field that says so.
"""

import json
import os
import re
import sys
import tarfile
import tempfile

STATUS = "var/lib/dpkg/status"


def manifests(blob, descriptor):
    """The manifests of all images below this one, each with its platform."""
    document = json.load(open(blob(descriptor["digest"])))
    if "manifests" in document:
        for entry in document["manifests"]:
            yield from manifests(blob, entry)
    else:
        config = json.load(open(blob(document["config"]["digest"])))
        yield f"{config['os']}/{config['architecture']}", document


def stanzas(text):
    """The packages in a status file, as dictionaries."""
    for stanza in text.split("\n\n"):
        # A line that begins with a space goes on with the one before.
        lines = re.sub(r"\n[ \t]+", " ", stanza.strip("\n")).split("\n")
        fields = dict(line.split(":", 1) for line in lines if ":" in line)
        if fields:
            yield {name: value.strip() for name, value in fields.items()}


def packages(text):
    for fields in stanzas(text):
        # One that was removed has left nothing but its configuration.
        if not fields["Status"].endswith(" installed"):
            continue
        name, version = fields["Package"], fields["Version"]
        source = re.fullmatch(r"(\S+)(?: \((\S+)\))?", fields.get("Source", name))
        yield f"package {name} {version} {fields['Architecture']} {source[1]} {source[2] or version}"
        # Built-Using, Static-Built-Using, X-Cargo-Built-Using, and whatever else there will be.
        for field, value in fields.items():
            if not field.endswith("Built-Using"):
                continue
            for entry in filter(None, (entry.strip() for entry in value.split(","))):
                used = re.fullmatch(r"(\S+) \(= (\S+)\)", entry)
                if not used:
                    sys.exit(f"packages: {field} of {name} has {entry!r}, which nobody understands")
                yield f"{field.lower()} - - - {used[1]} {used[2]}"


def main(platforms):
    found, lines = set(), set()
    with tempfile.TemporaryDirectory() as directory:
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as saved:
            saved.extractall(directory, filter="data")
        blob = lambda digest: os.path.join(directory, "blobs", *digest.split(":"))
        for descriptor in json.load(open(os.path.join(directory, "index.json")))["manifests"]:
            for platform, manifest in manifests(blob, descriptor):
                if platform not in platforms:
                    continue
                before = len(lines)
                for layer in manifest["layers"]:
                    with tarfile.open(blob(layer["digest"])) as files:
                        for file in files:
                            if file.name.removeprefix("./") == STATUS:
                                lines.update(packages(files.extractfile(file).read().decode()))
                if len(lines) > before:
                    found.add(platform)
    if missing := set(platforms) - found:
        sys.exit(f"packages: the image has none for {', '.join(sorted(missing))}")
    print("\n".join(sorted(lines)))


main(sys.argv[1:])
