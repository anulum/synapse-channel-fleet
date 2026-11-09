# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real agent activity on one hub for the operations acceptance
"""Leave participant, delivery and operation evidence on one hub, as working agents do.

Run as its own process against a real hub: a worker claims a task, declares its
operation, makes the effect (a file) and reports the outcome; a checker reads the
file and records its verification; the worker tells the checker with a directed
message whose delivery the hub confirms, and releases the task. Every wait for the
hub's answer is bounded. The hub must grant the ``operation-evidence`` permission
in the :data:`NAMESPACE` namespace. Prints one JSON document of the hub's answers.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any

from synapse_channel.client.agent import SynapseAgent
from synapse_channel.core.execution_outcome import ExecutionOutcome, OutcomeState
from synapse_channel.core.protocol import MessageType
from synapse_channel.result_verification import verify_file_change

NAMESPACE = "ACC"
"""Project namespace of the client's identities."""

TASK = "ops-acceptance"
"""The task the worker claims."""

OPERATION = "op-ops-acceptance"
"""The operation the worker declares on the task."""

EFFECT = "effect.txt"
"""The file the operation creates, relative to the working directory."""

CONTENT = "operations acceptance effect\n"
"""The file's exact content."""

ANSWER_SECONDS = 15.0
"""Bound on each wait for the hub's answer."""


class Seat:
    """One connected identity and the frames the hub sends it, in order."""

    def __init__(self, name: str, uri: str) -> None:
        self.frames: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.agent = SynapseAgent(
            name, self.frames.put, uri=uri, verbose=False, machine_identity=False
        )
        self._connection = asyncio.create_task(self.agent.connect())

    async def answer(self, kind: str, **match: object) -> dict[str, Any]:
        """Return the next frame of ``kind`` whose fields equal ``match``, within the bound."""
        async with asyncio.timeout(ANSWER_SECONDS):
            while True:
                frame = await self.frames.get()
                if frame.get("type") == kind and all(frame.get(k) == v for k, v in match.items()):
                    return frame

    async def joined(self) -> None:
        """Wait until the hub announces this identity as joined (its name is bound)."""
        await self.answer(MessageType.PRESENCE_UPDATE, event="joined", agent=self.agent.name)

    async def record(self, request: str, **fields: Any) -> str:
        """Send one operation record and return the hub's status for it."""
        await self.agent.send_message(
            MessageType.OPERATION_RECORD, target="System", request_id=request, **fields
        )
        result = await self.answer(MessageType.OPERATION_RECORD_RESULT, request_id=request)
        return str(result.get("status"))

    async def close(self) -> None:
        """Disconnect and wait for the connection task to end."""
        self.agent.running = False
        self._connection.cancel()
        await asyncio.gather(self._connection, return_exceptions=True)


async def leave_evidence(uri: str, workdir: Path) -> dict[str, object]:
    """Run the worker and the checker against ``uri`` and return the hub's answers.

    Parameters
    ----------
    uri : str
        The hub's WebSocket URI.
    workdir : pathlib.Path
        An existing directory for the operation's file.

    Returns
    -------
    dict
        The claim epoch, each record's status, the verification result and whether the
        hub delivered the message.
    """
    worker = Seat(f"{NAMESPACE}/worker", uri)
    checker = Seat(f"{NAMESPACE}/checker", uri)
    try:
        await worker.joined()
        await checker.joined()
        target = workdir / EFFECT
        digest = hashlib.sha256(CONTENT.encode()).hexdigest()
        await worker.agent.claim(TASK, note="operations acceptance", paths=[EFFECT])
        grant = await worker.answer(
            MessageType.CLAIM_GRANTED, task_id=TASK, owner=worker.agent.name
        )
        epoch = int(grant["epoch"])
        declared = await worker.record(
            f"declare-{TASK}",
            record="declare",
            task_id=TASK,
            operation_id=OPERATION,
            epoch=epoch,
            effect="file",
            effect_target={"path": EFFECT, "sha256": digest},
        )
        target.write_text(CONTENT, encoding="utf-8")
        done = OutcomeState.CONFIRMED_DONE
        report = ExecutionOutcome(
            OPERATION, "worker_process", done, "the effect was made", external_effect=done
        ).to_json()
        reported = await worker.record(
            f"outcome-{TASK}", record="outcome", task_id=TASK, operation_id=OPERATION, report=report
        )
        verification = verify_file_change(
            target, digest, operation_id=OPERATION, communication=done.value
        )
        verified = await checker.record(
            f"verification-{TASK}",
            record="verification",
            task_id=TASK,
            operation_id=OPERATION,
            verification=verification.to_json(),
        )
        await worker.agent.send_message(
            MessageType.CHAT,
            target=checker.agent.name,
            payload="the effect is made",
            receipt_requested=True,
            client_msg_id=f"told-{TASK}",
        )
        receipt = await worker.answer(MessageType.DELIVERY_RECEIPT, client_msg_id=f"told-{TASK}")
        await worker.agent.release(TASK, epoch=epoch)
        await worker.answer(MessageType.RELEASE_GRANTED, task_id=TASK)
        return {
            "epoch": epoch,
            "declared": declared,
            "outcome": reported,
            "verification": verified,
            "result": verification.result,
            "delivered": receipt.get("delivered"),
        }
    finally:
        await worker.close()
        await checker.close()


def main(argv: list[str] | None = None) -> int:
    """Leave the evidence on the hub named by ``--uri`` and print the hub's answers."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--uri", required=True)
    parser.add_argument("--workdir", type=Path, required=True)
    args = parser.parse_args(argv)
    print(json.dumps(asyncio.run(leave_evidence(args.uri, args.workdir)), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
