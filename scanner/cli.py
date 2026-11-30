import argparse
import os
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

from reports.export import render
from scanner.engine import scan
from scanner.parsers import InputError, supported
from scanner.risk_scoring import WEIGHTS


def collect(target):
    if target.is_symlink() or not target.exists():
        raise InputError("Input must be an existing non-symlink file or directory.")

    def paths():
        if target.is_file():
            yield target
            return
        for folder, dirs, files in os.walk(target, followlinks=False):
            dirs[:] = sorted(
                d
                for d in dirs
                if not d.startswith(".")
                and d not in {"node_modules", "__pycache__"}
                and not (Path(folder) / d).is_symlink()
            )
            for name in sorted(files):
                path = Path(folder) / name
                if supported(name) and not name.startswith(".") and not path.is_symlink() and path.is_file():
                    yield path

    batch, total = [], 0
    for path in paths():
        if len(batch) >= 100:
            raise InputError("More than 100 input files. Narrow the scan directory.")
        with path.open("rb") as stream:
            raw = stream.read(262145)
        total += len(raw)
        if len(raw) > 262144 or total > 2097152:
            raise InputError("Input exceeds scan size limits.")
        name = path.relative_to(target).as_posix() if target.is_dir() else path.name
        batch.append((name, raw.decode("utf-8")))
    return batch


def main(argv=None):
    p = argparse.ArgumentParser(description="Review local infrastructure configuration.")
    p.add_argument("path", type=Path)
    p.add_argument("--format", choices=["json", "html", "sarif"], default="json")
    p.add_argument("--sarif-root", type=Path, help="Repository root for SARIF artifact locations.")
    p.add_argument("--out", type=Path)
    p.add_argument("--fail-on", choices=["off", *WEIGHTS], default="off")
    p.add_argument(
        "--account-scope",
        action="store_true",
        help="Assert complete inventory for the CloudTrail presence check.",
    )
    args = p.parse_args(argv)
    try:
        files = collect(args.path)
        base = args.path if args.path.is_dir() else args.path.parent
        if args.out and any(args.out.resolve() == (base / name).resolve() for name, _ in files):
            raise InputError("Report output would replace an input file.")
        result = scan(files, args.account_scope)
        prefix = ""
        if args.sarif_root:
            folder = args.path if args.path.is_dir() else args.path.parent
            try:
                relative = folder.resolve().relative_to(args.sarif_root.resolve())
            except ValueError:
                raise InputError("Input is outside the SARIF repository root.") from None
            if relative.parts:
                prefix = relative.as_posix() + "/"
        output, _ = render(result, args.format, prefix)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            with NamedTemporaryFile(dir=args.out.parent, delete=False) as staged:
                temp_path = Path(staged.name)
            try:
                temp_path.write_text(output, encoding="utf-8")
                os.replace(temp_path, args.out)
            finally:
                temp_path.unlink(missing_ok=True)
        else:
            print(output)
    except (InputError, OSError, UnicodeError) as exc:
        print(
            str(exc) if isinstance(exc, InputError) else "Cannot read UTF-8 input or write the output.",
            file=sys.stderr,
        )
        return 2
    if any(d["message"].startswith("Could not parse") for d in result["diagnostics"]):
        return 2
    return int(
        args.fail_on != "off"
        and any(WEIGHTS[f["severity"]] >= WEIGHTS[args.fail_on] for f in result["findings"])
    )


if __name__ == "__main__":
    sys.exit(main())
