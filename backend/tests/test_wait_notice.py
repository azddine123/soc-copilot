"""Attentes de quota : chaque requête n'entend que ses propres attentes."""

import contextvars
import threading

from src.llm import wait_notice


def test_notify_does_nothing_without_listener():
    wait_notice.notify("m", 1.0)  # aucun écouteur : pas d'erreur


def test_notify_reaches_only_the_listener_of_the_current_context():
    heard: dict[str, list[tuple[str, float]]] = {"a": [], "b": []}
    barrier = threading.Barrier(2)

    def worker(name: str, seconds: float) -> None:
        wait_notice.listener.set(lambda model, wait: heard[name].append((model, wait)))
        barrier.wait()  # les deux écouteurs sont posés avant toute notification
        wait_notice.notify("groq/model", seconds)

    threads = [
        threading.Thread(target=contextvars.copy_context().run, args=(worker, "a", 1.0)),
        threading.Thread(target=contextvars.copy_context().run, args=(worker, "b", 2.5)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert heard == {"a": [("groq/model", 1.0)], "b": [("groq/model", 2.5)]}
