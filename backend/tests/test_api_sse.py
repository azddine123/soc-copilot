"""Passerelle SSE : format d'une trame et relais d'un travail synchrone exécuté en thread."""

import asyncio
import json
from typing import Any

from api.sse import Emit, format_event, stream_worker


def _collect(work) -> list[tuple[str, dict[str, Any]]]:
    async def run() -> list[str]:
        return [frame async for frame in stream_worker(work)]

    frames = asyncio.run(run())
    events = []
    for frame in frames:
        name_line, data_line = frame.strip("\n").split("\n")
        events.append((name_line.removeprefix("event: "), json.loads(data_line[6:])))
    return events


def test_format_event_is_one_sse_frame():
    assert format_event("stage", {"id": "llm"}) == 'event: stage\ndata: {"id":"llm"}\n\n'
    assert "é" in format_event("error", {"message": "réessayer"})


def test_stream_worker_relays_events_in_order_then_done():
    def work(emit: Emit) -> None:
        emit("stage", {"id": "llm"})
        emit("report", {"id": 1})

    assert [name for name, _ in _collect(work)] == ["stage", "report", "done"]


def test_stream_worker_turns_an_exception_into_error_then_done():
    def work(emit: Emit) -> None:
        emit("stage", {"id": "llm"})
        raise RuntimeError("panne")

    events = _collect(work)
    assert [name for name, _ in events] == ["stage", "error", "done"]
    error = events[1][1]
    assert error["message"]
    assert error["action"] == "Réessayer ; si l'erreur persiste, voir les logs du backend."


def test_stream_worker_done_carries_the_work_result():
    def work(emit: Emit) -> dict[str, Any]:
        emit("token", {"text": "a"})
        return {"message_id": "m1"}

    assert _collect(work)[-1] == ("done", {"message_id": "m1"})
