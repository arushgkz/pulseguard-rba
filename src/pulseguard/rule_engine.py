"""Sigma-compatible Detection-as-Code rule loader and evaluator (stdlib-only).

Supports:
- JSON rules and a practical YAML subset (dicts, lists, scalars, comments)
- Sigma field modifiers: contains, startswith, endswith, re, cidr, all
- Boolean condition expressions: and, or, not, parentheses, `1 of prefix*`, `all of prefix*`
- Logsource scoping (category, source/product)
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Iterable

from .models import DetectionHit, DetectionRule, NormalizedEvent, Severity


def _parse_scalar(text: str) -> Any:
    val = text.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in {"null", "none", "~"}:
        return None
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    try:
        if "." in val:
            return float(val)
        return int(val)
    except ValueError:
        return val


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:i]
    return line


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal indentation-based YAML parser sufficient for standard Sigma rules."""
    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.strip()))

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(tokens):
            return {}, idx
        indent, content = tokens[idx]
        if content.startswith("- "):
            items: list[Any] = []
            while idx < len(tokens) and tokens[idx][0] == indent and tokens[idx][1].startswith("- "):
                item_text = tokens[idx][1][2:].strip()
                idx += 1
                if ":" in item_text and not item_text.startswith(("'", '"')):
                    k, v = item_text.split(":", 1)
                    obj: dict[str, Any] = {k.strip(): _parse_scalar(v) if v.strip() else None}
                    if idx < len(tokens) and tokens[idx][0] > indent:
                        nested, idx = parse_block(idx, indent + 1)
                        if isinstance(nested, dict):
                            obj.update(nested)
                    items.append(obj)
                else:
                    items.append(_parse_scalar(item_text))
            return items, idx

        mapping: dict[str, Any] = {}
        while idx < len(tokens) and tokens[idx][0] >= min_indent:
            cur_indent, cur_content = tokens[idx]
            if cur_indent < indent:
                break
            if cur_content.startswith("- "):
                break
            if ":" not in cur_content:
                idx += 1
                continue
            key, rest = cur_content.split(":", 1)
            key = key.strip()
            rest = rest.strip()
            idx += 1
            if rest:
                mapping[key] = _parse_scalar(rest)
            elif idx < len(tokens) and tokens[idx][0] > cur_indent:
                child, idx = parse_block(idx, cur_indent + 1)
                mapping[key] = child
            else:
                mapping[key] = {}
        return mapping, idx

    result, _ = parse_block(0, 0)
    if not isinstance(result, dict):
        raise ValueError("YAML rule root must be a mapping")
    return result


def _parse_mitre_tags(tags: list[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    tactics: list[str] = []
    techniques: list[str] = []
    for tag in tags:
        low = str(tag).lower().strip()
        if not low.startswith("attack."):
            continue
        suffix = low[len("attack."):]
        if re.fullmatch(r"t\d{4}(\.\d{3})?", suffix):
            tech = suffix.upper()
            if tech not in techniques:
                techniques.append(tech)
        else:
            if suffix not in tactics:
                tactics.append(suffix)
    return tuple(tactics), tuple(techniques)


def rule_from_dict(data: dict[str, Any], fallback_id: str = "rule-unknown") -> DetectionRule:
    """Convert a parsed Sigma-style dictionary into a DetectionRule."""
    raw_level = str(data.get("level", "medium")).lower()
    try:
        level = Severity(raw_level)
    except ValueError:
        level = Severity.MEDIUM

    tags = [str(t) for t in (data.get("tags") or [])]
    tag_tactics, tag_techniques = _parse_mitre_tags(tags)
    tactics = tuple(data.get("tactics") or tag_tactics)
    techniques = tuple(data.get("techniques") or tag_techniques)

    raw_fp = data.get("falsepositives") or data.get("false_positives") or []
    if isinstance(raw_fp, str):
        raw_fp = [raw_fp]

    raw_risk = data.get("risk_score")
    risk_score = float(raw_risk) if raw_risk is not None else None

    return DetectionRule(
        rule_id=str(data.get("id") or data.get("rule_id") or fallback_id),
        title=str(data.get("title") or fallback_id),
        description=str(data.get("description") or ""),
        level=level,
        logsource={str(k): str(v).lower() for k, v in (data.get("logsource") or {}).items()},
        detection=dict(data.get("detection") or {}),
        tactics=tactics,
        techniques=techniques,
        risk_score=risk_score,
        false_positives=tuple(str(x) for x in raw_fp),
        tags=tuple(tags),
        status=str(data.get("status") or "experimental"),
    )


def load_rule_file(path: str | Path) -> DetectionRule:
    """Load a single detection rule from a JSON or YAML file."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    if file_path.suffix.lower() == ".json":
        data = json.loads(text)
    elif file_path.suffix.lower() in {".yml", ".yaml"}:
        data = parse_simple_yaml(text)
    else:
        raise ValueError(f"Unsupported rule extension: {file_path.suffix}")
    if not isinstance(data, dict):
        raise ValueError(f"Rule file {file_path} must contain an object/mapping")
    return rule_from_dict(data, fallback_id=file_path.stem)


def load_rules(path: str | Path) -> list[DetectionRule]:
    """Load all JSON/YAML detection rules from a directory or single file."""
    target = Path(path)
    if target.is_file():
        return [load_rule_file(target)]
    if not target.is_dir():
        raise FileNotFoundError(f"Rules path does not exist: {target}")
    rules: list[DetectionRule] = []
    for file_path in sorted(target.rglob("*")):
        if file_path.is_file() and file_path.suffix.lower() in {".json", ".yml", ".yaml"}:
            rules.append(load_rule_file(file_path))
    return rules


def _match_single_value(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    if actual is None:
        return False
    if "cidr" in modifiers:
        try:
            net = ipaddress.ip_network(str(expected), strict=False)
            addr = ipaddress.ip_address(str(actual))
            return addr in net
        except ValueError:
            return False
    actual_str = str(actual)
    expected_str = str(expected)
    if "re" in modifiers:
        try:
            return re.search(expected_str, actual_str, re.IGNORECASE) is not None
        except re.error:
            return False
    a_low = actual_str.lower()
    e_low = expected_str.lower()
    if "contains" in modifiers:
        return e_low in a_low
    if "startswith" in modifiers:
        return a_low.startswith(e_low)
    if "endswith" in modifiers:
        return a_low.endswith(e_low)
    return a_low == e_low


def _match_field_expr(event_dict: dict[str, Any], field_spec: str, expected: Any) -> tuple[bool, Any]:
    parts = field_spec.split("|")
    field_name = parts[0]
    modifiers = [m.lower() for m in parts[1:]]
    actual = event_dict.get(field_name)
    if actual is None:
        # Case-insensitive fallback lookup
        for k, v in event_dict.items():
            if k.lower() == field_name.lower():
                actual = v
                break
    if isinstance(expected, list):
        if "all" in modifiers:
            ok = all(_match_single_value(actual, item, modifiers) for item in expected)
        else:
            ok = any(_match_single_value(actual, item, modifiers) for item in expected)
        return ok, actual
    return _match_single_value(actual, expected, modifiers), actual


def _eval_selection(selection: Any, event_dict: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    if isinstance(selection, list):
        for item in selection:
            ok, fields = _eval_selection(item, event_dict)
            if ok:
                return True, fields
        return False, {}
    if not isinstance(selection, dict):
        return False, {}
    matched: dict[str, Any] = {}
    for field_spec, expected in selection.items():
        ok, actual = _match_field_expr(event_dict, field_spec, expected)
        if not ok:
            return False, {}
        matched[field_spec.split("|")[0]] = actual
    return True, matched


def _wildcard_match(name: str, pattern: str) -> bool:
    regex = "^" + re.escape(pattern).replace(r"\*", ".*") + "$"
    return re.match(regex, name) is not None


def _tokenize_condition(condition: str) -> list[str]:
    # Collapse `1 of <pattern>` and `all of <pattern>` into single sentinel tokens
    normalized = re.sub(
        r"\b(1|all)\s+of\s+([A-Za-z0-9_*]+)(?=\s|\)|$)",
        lambda m: f"__OF__{m.group(1)}__{m.group(2)}__",
        condition,
        flags=re.IGNORECASE,
    )
    pattern = r"\(|\)|\b(?:and|or|not)\b|__OF__(?:1|all)__[A-Za-z0-9_*]+__|[A-Za-z0-9_]+"
    return re.findall(pattern, normalized, flags=re.IGNORECASE)


def _eval_condition(condition: str, sel_results: dict[str, bool]) -> bool:
    tokens = _tokenize_condition(condition)
    pos = 0

    def eval_term(tok: str) -> bool:
        if tok.startswith("__OF__") and tok.endswith("__"):
            _, rest = tok.split("__OF__", 1)
            quant, pat = rest[:-2].split("__", 1)
            keys = [k for k in sel_results if _wildcard_match(k, pat)]
            if not keys:
                return False
            if quant.lower() == "all":
                return all(sel_results[k] for k in keys)
            return any(sel_results[k] for k in keys)
        return sel_results.get(tok, False)

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and tokens[pos].lower() == "or":
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_not()
        while pos < len(tokens) and tokens[pos].lower() == "and":
            pos += 1
            rhs = parse_not()
            val = val and rhs
        return val

    def parse_not() -> bool:
        nonlocal pos
        if pos < len(tokens) and tokens[pos].lower() == "not":
            pos += 1
            return not parse_not()
        return parse_primary()

    def parse_primary() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            return False
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                pos += 1
            return val
        pos += 1
        return eval_term(tok)

    return parse_or()


def _logsource_matches(rule: DetectionRule, event: NormalizedEvent) -> bool:
    if not rule.logsource:
        return True
    expected_source = rule.logsource.get("source") or rule.logsource.get("product")
    if expected_source and expected_source not in {"any", event.source.lower()}:
        return False
    expected_cat = rule.logsource.get("category")
    if expected_cat and expected_cat not in {"any", event.category.lower()}:
        return False
    return True


def evaluate_event(event: NormalizedEvent, rules: Iterable[DetectionRule]) -> list[DetectionHit]:
    """Evaluate a single normalized event against a collection of detection rules."""
    event_dict = event.to_dict()
    hits: list[DetectionHit] = []
    for rule in rules:
        if not _logsource_matches(rule, event):
            continue
        condition = str(rule.detection.get("condition", "")).strip()
        if not condition:
            continue
        sel_results: dict[str, bool] = {}
        matched_fields: dict[str, Any] = {}
        for name, spec in rule.detection.items():
            if name == "condition":
                continue
            ok, fields = _eval_selection(spec, event_dict)
            sel_results[name] = ok
            if ok:
                matched_fields.update(fields)
        if _eval_condition(condition, sel_results):
            hit_hash = hashlib.sha256(
                f"{rule.rule_id}:{event.event_id}".encode("utf-8")
            ).hexdigest()[:12]
            hits.append(
                DetectionHit(
                    hit_id=f"hit-{hit_hash}",
                    rule=rule,
                    event=event,
                    risk_score=rule.effective_risk_score,
                    matched_fields=matched_fields,
                )
            )
    return hits


def evaluate_rules(events: Iterable[NormalizedEvent], rules: Iterable[DetectionRule]) -> list[DetectionHit]:
    """Evaluate a stream of normalized events against detection rules."""
    rule_list = list(rules)
    all_hits: list[DetectionHit] = []
    for event in events:
        all_hits.extend(evaluate_event(event, rule_list))
    return all_hits
