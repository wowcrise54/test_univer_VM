"""Input contracts used by the inventory, analytics and search workers."""
import json

import pytest
from fastapi import HTTPException

from app.api.vulnerabilities import vulnerabilities
from app.repositories.asset_cards import queries, search_index, tree
from app.repositories.asset_cards import vulnerabilities as findings
from app.repositories.vulnerability_rows import _decode_trending_passport


def rule(operator, value=None):
    return {"field_path": "asset.hostname", "operator": operator, "value": value}


@pytest.mark.parametrize("node,reason", [
    (None, "object"),
    ({"rules": []}, "at least one"),
    ({"combinator": "xor"}, "combinator"),
    (rule(None), "operator"),
    ({"match_scope": "same_entity", "rules": [rule("not_exists")]}, "not_exists"),
    ({"match_scope": "same_entity", "rules": [{"rules": [rule("exists")]}]}, "host-scoped"),
    ({"rules": [rule("exists")] * 21}, "at most 20"),
])
def test_query_validation_rejects_invalid_trees(node, reason):
    with pytest.raises(ValueError, match=reason):
        queries.validate_asset_query_tree(node)


def test_query_scope_cannot_silently_change():
    assert queries.collect_asset_query_rules(None) == []
    with pytest.raises(ValueError, match="nested"):
        queries.validate_asset_query_tree(rule("exists"), depth=4)
    with pytest.raises(ValueError, match="correlated"):
        queries.compile_asset_query_node({"match_scope": "same_entity", "rules": [rule("not_exists")]})
    assert queries.compile_asset_query_rule(rule("not_exists"))[2] == "host"
    assert queries.compile_asset_query_rule(rule("exists"))[2] == "entity"


@pytest.mark.parametrize("bad", [{}, rule("in", []), rule("unsupported"), rule("gte", "bad")])
def test_invalid_predicates_do_not_emit_sql(bad):
    with pytest.raises(ValueError):
        queries.compile_asset_query_rule(bad)


@pytest.mark.parametrize("operator,value,expected", [
    ("starts_with", "Ab", "ab%"), ("contains", "Ab", "%ab%"),
    ("not_equals", "Ab", "ab"), ("equals", "Ab", "ab"),
    ("gte", 3, 3), ("is_true", None, True), ("is_false", None, False),
])
def test_query_uses_typed_parameters(operator, value, expected):
    sql, parameters, scope = queries.compile_asset_query_rule(rule(operator, value))
    assert scope == "entity" and parameters[-1] == expected
    assert "asset.hostname" not in sql and sql.count("%s") == len(parameters)


@pytest.mark.parametrize("operator,value,matched", [
    ("exists", None, True), ("not_exists", None, False), ("is_true", None, True),
    ("in", "aa,192.0.2.3", True), ("in", ["unknown"], False),
    ("in_cidr", "192.0.2.0/24", True), ("in_cidr", "bad", False),
    ("starts_with", "192.", True), ("contains", ".0.", True),
    ("gte", 3, True), ("lt", 2, False),
])
def test_evidence_matches_only_selected_values(operator, value, matched):
    field = {"value_text": "192.0.2.3", "value_boolean": True, "value_number": 3}
    assert queries.asset_query_evidence_matches(field, rule(operator, value)) is matched


def test_nested_inventory_values_keep_entity_boundaries():
    rows = search_index.build_asset_card_search_rows({
        "root": {"data": {"interfaces": [{"data": {"aliases": ["A", "B"]}}]}},
        "nodes": [None, {}, {"path": "asset.cpu", "data": {"count": 4}}],
        "collections": [None, {}, {"path": "asset.apps", "items": [
            {"data": {"name": "First"}}, "Second", {"name": "Third"},
        ]}],
    })
    values = {(r[0], r[4]) for r in rows}
    assert {("asset", "A"), ("asset", "B"), ("asset.cpu", "4"),
            ("asset.apps[0]", "First"), ("asset.apps[1]", "Second"), ("asset.apps[2]", "Third")} <= values


def test_tree_reads_heterogeneous_collections_without_losing_scalar_values():
    assert tree.asset_tree_parent_path("asset.apps[3]") == "asset.apps"
    assert tree.asset_path_label("asset.apps[3]") == "Item 4"
    assert tree.asset_collection_meta({}) == ""
    assert tree.asset_collection_meta({"fetched_count": 2, "reported_count": 3}) == "2 / 3"
    assert tree.asset_collection_meta({"fetched_count": 2, "reported_count": 2}) == "2"
    assert tree.asset_collection_columns([]) == tree.asset_collection_columns([{"value": "a"}])
    assert tree.asset_collection_columns([{"data": None}])[0]["key"] == "display_name"
    columns = tree.asset_collection_columns([{
        "displayName": "Entry", "objectId": "id", "type": "item",
        "data": {"name": "x", "version": "2", "type": "item", "nested": {"a": 1}},
    }])
    keys = [c["key"] for c in columns]
    assert keys.count("type") == 1 and keys.index("name") < keys.index("version")
    assert "nested" not in keys
    assert tree._asset_collection_detail_row({"item_json": "42", "data_json": "[]"}, 3, [])["value"] == 42


def test_incomplete_group_documents_do_not_invent_findings():
    item = {"vulnerability_instance_id": "id"}
    groups = findings.iter_asset_card_vulnerability_groups({"sources": [
        None, {}, {"source": "os", "collection_type": "widget", "groups": [
            None, {}, {"collection_id": "group", "items": [None, item, item]},
        ]},
    ]})
    assert len(groups) == 1
    assert findings.deduplicate_asset_card_vulnerability_findings(groups) == ([(groups[0], item)], 1)
    assert findings._asset_vulnerability_group({"group_json": "null", "source_type": "os"})["source"] == "os"
    assert isinstance(findings._decode_asset_vulnerability_finding({"finding_json": "[]"}), dict)


@pytest.mark.parametrize("score,severity", [(None, "unknown"), (0, "low"), (4, "medium"), (7, "high"), (9, "critical")])
@pytest.mark.parametrize("cves", [[" CVE-2026-1234 "], [None, {}, {"name": "CVE-2026-1234"}], []])
def test_trending_passport_fallbacks(score, severity, cves):
    row = _decode_trending_passport({
        "external_id": "CVE-2026-1234", "cves_json": json.dumps(cves), "score_numeric": score,
    })
    assert (row["cve"], row["severity"]) == ("CVE-2026-1234", severity)


def test_inverted_cvss_range_is_rejected_before_lookup():
    with pytest.raises(HTTPException) as error:
        vulnerabilities(None, cvss_min=8, cvss_max=2)
    assert error.value.status_code == 422 and error.value.detail["code"] == "INVALID_CVSS_RANGE"
