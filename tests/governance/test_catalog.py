from agentshield.governance import load_catalog, owasp_coverage
from agentshield.governance.catalog import coverage_markdown


def test_catalog_loads_and_validates():
    catalog = load_catalog()
    assert len(catalog.owasp) == 10
    assert all(cid.startswith("LLM") for cid in catalog.owasp)
    assert {c.id for c in catalog.controls}  # non-empty, unique (validated on load)


def test_every_control_maps_to_a_real_owasp_id():
    catalog = load_catalog()
    for control in catalog.controls:
        assert control.owasp
        assert all(item in catalog.owasp for item in control.owasp)


def test_coverage_lists_every_category_including_gaps():
    coverage = owasp_coverage()
    assert set(coverage) == set(load_catalog().owasp)
    # The mapping is honest about what is not addressed.
    assert coverage["LLM02"], "sensitive-info disclosure must be covered"
    assert coverage["LLM10"] == [], "unbounded consumption is out of scope"


def test_coverage_markdown_names_each_category():
    table = coverage_markdown()
    for item in load_catalog().owasp:
        assert item in table
    assert "_not addressed_" in table


def test_flow_controls_point_at_the_flow_module():
    catalog = load_catalog()
    flow = [c for c in catalog.controls if c.module == "agentshield.flow"]
    assert any(c.id == "flow-tenant-isolation" for c in flow)
    assert any(c.id == "flow-confidentiality-egress" for c in flow)
