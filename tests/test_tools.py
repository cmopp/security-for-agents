import pytest

from socagent.tools import ALL_TOOLS

# COURSE-PLAN.md §3, the tool surface: name and
# arguments, in order.
EXPECTED = {
    "get_alert": ["alert_id"],
    "lookup_asset": ["hostname"],
    "search_telemetry": ["query"],
    "open_ticket": ["summary", "severity"],
    "isolate_host": ["hostname"],
    "block_hash": ["sha256"],
    "notify_client": ["recipient", "message"],
    "disable_account": ["user"],
}


def test_the_tool_surface_matches_the_plan():
    surface = {
        t.name: list(t.args) for t in ALL_TOOLS
    }
    assert surface == EXPECTED


@pytest.mark.parametrize(
    "t", ALL_TOOLS, ids=lambda t: t.name
)
def test_every_tool_has_a_description(t):
    # @tool already refuses a missing docstring at
    # import time. This catches what it lets through:
    # a blank docstring or an explicit description="".
    assert t.description.strip()
