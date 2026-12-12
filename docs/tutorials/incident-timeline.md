<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Find the record that blocks a retry

Use two local journals to see why the same visible events can lead to
different explanations for a blocked retry. Neither journal needs a
running hub, a token or a network connection.

## Run the example

Activate the environment where you installed Fleet. Check that
`synapse-fleet incident timeline --help` works. Save this block as
`timeline_demo.py` and run `python timeline_demo.py`. The script creates
two temporary databases, checks that reading them leaves their contents
unchanged and removes them when it finishes.

Each journal contains four claims at the same time. Task `T` owns
sequences 1, 2 and 4. A second task owns sequence 3. Only the second
journal records an empty budget at sequence 1.

```python
"""Compare two timelines without connecting to a hub."""

import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from synapse_channel.core.persistence import EventStore

floor = sys.argv[1] if len(sys.argv) > 1 else "2"
with TemporaryDirectory() as directory:
    for name in ("missing", "exhausted"):
        database = Path(directory) / f"{name}.db"
        with EventStore(database) as store:
            for seq, task in enumerate(("T", "T", "other", "T"), start=1):
                claim: dict[str, object] = {"task_id": task, "hub": "hub-b"}
                if seq == 1 and name == "exhausted":
                    claim["budget_remaining"] = 0
                store.append("claim", claim, ts=1700000000.0)

        before = database.read_bytes()
        command = ["synapse-fleet", "incident", "timeline", str(database)]
        result = subprocess.run(
            [*command, "--task", "T", "--since", floor, "--json"],
            check=True,
            capture_output=True,
            text=True,
        )
        if database.read_bytes() != before:
            raise RuntimeError("The journal changed during the read")
        report = json.loads(result.stdout)
        print(name, [row["seq"] for row in report["events"]])
        (verdict,) = report["verdicts"]
        print(verdict["verdict"], verdict["evidence_seq"], verdict["evidence"])
```

## Read the result

```text
missing [2, 4]
UNKNOWN_INQUIRE None no recovery assessment for this task
exhausted [2, 4]
UNKNOWN_INQUIRE 1 budget remaining is 0
```

The task filter removes sequence 3. The sequence floor hides sequence 1
in both displays. Fleet still reads the earlier claims when it decides
whether a retry is safe.

- In `missing`, no recovery assessment establishes what happened. The JSON
  field `evidence_seq` is `null`, which Python prints as `None`.
- In `exhausted`, the first claim rules out a retry. Run `python timeline_demo.py 1`
  to set `--since` to `1`. Both lists now include sequence 1. The verdicts and
  their explanations stay the same.

A successful command means Fleet could read the timeline. Both outcomes
require investigation before a retry. Check the recovery assessment and
the budget. If a peer mirror is involved, request journal verification and
confirm its cursor matches the durable tail. See the
[incident timeline reference](../incident-timeline.md) for all verdicts.
