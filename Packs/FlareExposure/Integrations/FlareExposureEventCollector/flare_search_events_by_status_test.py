import pytest
from CommonServerPython import DemistoException
from FlareExposureEventCollector import flare_search_events_by_status_command


class FakeClient:
    def __init__(self, pages: dict[str | None, dict]):
        self.pages = pages
        self.calls: list[dict] = []

    def get_dap_sync_events(self, **kwargs):
        self.calls.append(kwargs)
        return self.pages[kwargs["from_cursor"]]


def _item(uid: str) -> dict:
    return {"metadata": {"uid": uid}}


def test_search_by_status_pages_through_results_and_dedupes():
    client = FakeClient(
        {
            None: {"items": [_item("a"), _item("b")], "next": "c1"},
            "c1": {"items": [_item("b"), _item("c")], "next": None},
        }
    )
    result = flare_search_events_by_status_command(client, {}, {"status": "Ignored", "from": "2026-01-01T00:00:00Z"})
    assert result.outputs == {"Status": "ignored", "From": "2026-01-01T00:00:00Z", "Complete": True, "UIDs": ["a", "b", "c"]}
    assert all(call["statuses"] == ["ignored"] and call["matched_at_gte"] == "2026-01-01T00:00:00Z" for call in client.calls)


def test_search_by_status_defaults_to_the_configured_initial_backfill():
    client = FakeClient({None: {"items": [], "next": None}})
    result = flare_search_events_by_status_command(client, {"first_fetch": "7 days"}, {"status": "remediated"})
    assert result.outputs["UIDs"] == []
    assert result.outputs["From"] == client.calls[0]["matched_at_gte"]


def test_search_by_status_rejects_other_statuses():
    with pytest.raises(DemistoException, match="status must be one of"):
        flare_search_events_by_status_command(FakeClient({}), {}, {"status": "open"})


def test_search_by_status_reports_an_incomplete_search_when_max_pages_is_reached():
    client = FakeClient({None: {"items": [_item("a")], "next": "c1"}, "c1": {"items": [_item("b")], "next": "c2"}})
    result = flare_search_events_by_status_command(
        client, {}, {"status": "ignored", "from": "2026-01-01T00:00:00Z", "max_pages": "2"}
    )
    assert result.outputs["Complete"] is False
    assert result.outputs["UIDs"] == ["a", "b"]
