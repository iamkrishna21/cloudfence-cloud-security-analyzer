import json
import re
from pathlib import PurePosixPath

import hcl2
import yaml
from hcl2.parser import parser as hcl_parser
from yaml.events import AliasEvent
from yaml.nodes import ScalarNode, SequenceNode

from scanner.types import Parsed, Resource


class InputError(ValueError):
    pass


def supported(path):
    p = PurePosixPath(path)
    return (
        p.suffix.lower() in {".tf", ".yaml", ".yml", ".json"}
        or p.name == "Dockerfile"
        or p.name.startswith("Dockerfile.")
        or p.name.endswith(".dockerfile")
    )


def validate_files(files):
    if not 1 <= len(files) <= 100:
        raise InputError("Submit between 1 and 100 files.")
    seen = set()
    size = 0
    for path, content in files:
        if (
            len(path) > 240
            or not re.fullmatch(r"[A-Za-z0-9_./@+-]+", path)
            or any(p in {"", ".", ".."} for p in path.split("/"))
            or path in seen
        ):
            raise InputError("File names must be unique, safe relative paths.")
        if not supported(path):
            raise InputError("Unsupported file extension.")
        seen.add(path)
        try:
            length = len(content.encode("utf-8"))
        except UnicodeError:
            raise InputError("Files must contain valid UTF-8 text.") from None
        size += length
        if length > 262144 or size > 2097152:
            raise InputError("Limit is 256 KiB per file and 2 MiB per scan.")


class TemplateLoader(yaml.SafeLoader):
    def __init__(self, stream):
        super().__init__(stream)
        self.depth = self.nodes = 0
        self.lines = {}
        self.property_lines = {}

    def compose_node(self, parent, index):
        self.depth += 1
        self.nodes += 1
        if self.depth > 64 or self.nodes > 30000 or self.check_event(AliasEvent):
            raise InputError("YAML nesting, alias or node limit.")
        try:
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1

    def construct_mapping(self, node, deep=False):
        keys = [k.value for k, _ in node.value if isinstance(k, ScalarNode)]
        if len(keys) != len(set(keys)):
            raise InputError("Duplicate mapping keys.")
        return super().construct_mapping(node, deep)

    def construct_yaml_map(self, node):
        data = {}
        self.lines[id(data)] = node.start_mark.line + 1
        self.property_lines[id(data)] = {
            k.value: v.start_mark.line + 1 for k, v in node.value if isinstance(k, ScalarNode)
        }
        yield data
        data.update(self.construct_mapping(node))


def intrinsic(loader, suffix, node):
    if isinstance(node, ScalarNode):
        value = loader.construct_scalar(node)
    elif isinstance(node, SequenceNode):
        value = loader.construct_sequence(node)
    else:
        value = loader.construct_mapping(node)
    return {suffix if suffix in {"Ref", "Condition"} else "Fn::" + suffix: value}


TemplateLoader.add_constructor("tag:yaml.org,2002:map", TemplateLoader.construct_yaml_map)
TemplateLoader.add_multi_constructor("!", intrinsic)


def terraform(path, source):
    tree = hcl_parser().parse(source + "\n")
    data = hcl2.transform(tree, with_meta=True)
    locations = {}
    for block in tree.children[0].children:
        if block.data == "block":
            locations[block.meta.line] = {
                str(attr.children[0].children[0]): attr.meta.line
                for attr in block.children[-1].children
                if getattr(attr, "data", None) == "attribute"
            }
    resources = []
    for block in data.get("resource", []):
        for kind, instances in block.items():
            for name, props in instances.items():
                resources.append(
                    Resource(
                        kind,
                        name,
                        props,
                        path,
                        props.get("__start_line__"),
                        "tf",
                        locations.get(props.get("__start_line__"), {}),
                    )
                )
    return Parsed(resources, data, True)


def cloudformation(path, source):
    is_json = path.lower().endswith(".json")
    if is_json:
        value = json.loads(source)  # JSON scalar semantics differ from YAML 1.1.
    loader = TemplateLoader(source)
    try:
        marked = loader.get_single_data()
        lookup = loader.lines
    finally:
        loader.dispose()
    value = value if is_json else marked
    if not isinstance(value, dict) or "Resources" not in value:
        return Parsed(data=value, diagnostics=["No CloudFormation Resources mapping. Secret checks only."])
    blocks = value["Resources"]
    if not isinstance(blocks, dict):
        raise InputError("Resources must be a mapping.")
    resources = []
    for name, block in blocks.items():
        if not isinstance(block, dict) or not isinstance(block.get("Type"), str):
            raise InputError("Resource declaration has no type.")
        props = block.get("Properties", {})
        if not isinstance(props, dict):
            raise InputError("Resource properties must be a mapping.")
        line = lookup.get(id(marked["Resources"].get(name)))
        marked_props = marked["Resources"].get(name, {}).get("Properties")
        fields = loader.property_lines.get(id(marked_props), {})
        resources.append(Resource(block["Type"], str(name), props, path, line, "cfn", fields))
    return Parsed(resources, value, True)


def dockerfile(path, source):
    instructions = []
    pending = ""
    start = 1
    for num, line in enumerate(source.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not pending:
            start = num
        pending += line.rstrip("\\").strip() + " "
        if line.endswith("\\"):
            continue
        parts = pending.strip().split(None, 1)
        if len(parts) == 2:
            instructions.append((parts[0].upper(), parts[1], start))
        pending = ""
    stages = [i for i, entry in enumerate(instructions) if entry[0] == "FROM"]
    if pending or not stages:
        raise InputError("Invalid Dockerfile stage.")
    final = instructions[stages[-1] :]
    aliases = [
        v.split()[-1].lower()
        for op, v, _ in instructions[: stages[-1]]
        if op == "FROM" and " as " in v.lower()
    ]
    return Parsed(
        [
            Resource(
                "docker_image",
                "final",
                {"instructions": final, "stages": aliases},
                path,
                final[0][2],
                "docker",
            )
        ]
    )


def parse(path, source):
    if path.lower().endswith(".tf"):
        return terraform(path, source)
    if path.lower().endswith((".yaml", ".yml", ".json")):
        return cloudformation(path, source)
    return dockerfile(path, source)
