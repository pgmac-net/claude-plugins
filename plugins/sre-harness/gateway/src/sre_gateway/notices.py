"""The gateway's own words: what a person, or a refused agent, is told."""

from __future__ import annotations

QUESTION_TURNS = 10
QUESTION_REFUSAL = (
    "Refused without asking: this is a read-only question, which may only read. "
    "Do not retry; say in your answer what this would have checked or changed."
)
QUESTION_BUSY = "The agent sessions are busy with incident work; ask again later."
QUESTION_PREEMPTED = "This question ended to free the agent for incident work. Ask again with `/sre`."
QUESTION_ENDED = "This question has ended; ask again with `/sre`."
RECLAIMED = "The agent stopped to free a session for other work. Your next message here resumes it."
TRIAGE_REFUSAL = (
    "Refused without asking: this is an unattended triage, which may only read, keep its record and propose a fix. "
    "Do not retry; say in the summary what this would have checked or changed. The exception is a timeline entry "
    "or another write to this record: write it as one command on one line, with no variable, backtick or line "
    "break, and run it again."
)
