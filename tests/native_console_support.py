# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — private owned native console qualification
"""Send native stop events only after admitting an isolated console's actual audience."""

from __future__ import annotations

import ctypes
import json
import os
import subprocess
from typing import Any, cast


def object_map(value: object) -> dict[str, object]:
    """Validate the string-key identity rows returned by native process inspection."""
    assert isinstance(value, dict) and all(isinstance(key, str) for key in value)
    return cast(dict[str, object], value)


class OwnedConsole:
    """Bind fixed Win32 ABIs; dynamic types remain only at the foreign-call boundary."""

    def __init__(self) -> None:
        """Load the native console DLL without allocating or attaching any console."""
        assert os.name == "nt"
        native: Any = ctypes
        self._native = native
        self._library = native.WinDLL("kernel32", use_last_error=True)
        specs: dict[str, tuple[list[Any], Any]] = {
            "FreeConsole": ([], ctypes.c_int32),
            "AttachConsole": ([ctypes.c_uint32], ctypes.c_int32),
            "SetConsoleCtrlHandler": ([ctypes.c_void_p, ctypes.c_int32], ctypes.c_int32),
            "GenerateConsoleCtrlEvent": ([ctypes.c_uint32, ctypes.c_uint32], ctypes.c_int32),
            "GetConsoleProcessList": ([ctypes.c_void_p, ctypes.c_uint32], ctypes.c_uint32),
        }
        self._functions: dict[str, Any] = {}
        self._ignore_break: Any = None
        for name, (arguments, result) in specs.items():
            function = getattr(self._library, name)
            function.argtypes = arguments
            function.restype = result
            self._functions[name] = function

    def _call(self, name: str, *arguments: object) -> int:
        """Validate the actual fixed-width result before interpreting any foreign call."""
        result: object = self._functions[name](*arguments)
        assert isinstance(result, int) and not isinstance(result, bool)
        if result == 0:
            error: object = self._native.get_last_error()
            assert isinstance(error, int)
            raise OSError(error, "owned native console operation failed")
        return result

    def prepare_child(self) -> None:
        """Detach only this probe and enable Ctrl+C processing before its child is born."""
        self._call("FreeConsole")
        self._call("SetConsoleCtrlHandler", None, 0)

    def members(self) -> list[int]:
        """Read a bounded original list of clients of the currently attached console."""
        array = (ctypes.c_uint32 * 16)()
        count = self._call("GetConsoleProcessList", ctypes.byref(array), 16)
        assert count <= 16, "isolated console audience exceeded its admitted bound"
        result = []
        for index in range(count):
            value: object = array[index]
            assert isinstance(value, int) and value > 0
            result.append(value)
        return sorted(result)

    def send_owned_stop(self, child: subprocess.Popen[str], event: str) -> dict[str, object]:
        """Prove every console client is this probe or an owned descendant, then signal."""
        assert event in {"INT", "BREAK"}
        assert child.poll() is None
        self._call("AttachConsole", child.pid)
        self._call("SetConsoleCtrlHandler", None, 1)
        if event == "BREAK":

            def ignore_break(control_event: int) -> int:
                """Consume Ctrl+Break only in this isolated supervising probe."""
                return int(control_event == 1)

            self._ignore_break = self._native.WINFUNCTYPE(ctypes.c_int32, ctypes.c_uint32)(
                ignore_break
            )
            self._call("SetConsoleCtrlHandler", self._ignore_break, 1)
        audience = self.members()
        assert os.getpid() in audience and child.pid in audience
        targets = [pid for pid in audience if pid != os.getpid()]
        dollar = chr(36)
        script = (
            dollar + "ErrorActionPreference='Stop';" + dollar + "rows=@();"
            "foreach("
            + dollar
            + "id0 in @("
            + ",".join(map(str, targets))
            + ")){"
            + dollar
            + "p=Get-CimInstance Win32_Process -Filter ('ProcessId='+"
            + dollar
            + "id0);"
            "if(-not "
            + dollar
            + "p){throw 'console audience disappeared'};"
            + dollar
            + "rows+=[ordered]@{pid="
            + dollar
            + "p.ProcessId;parent="
            + dollar
            + "p.ParentProcessId;birth="
            + dollar
            + "p.CreationDate.ToUniversalTime().ToString('o')};};"
            "ConvertTo-Json -InputObject @(" + dollar + "rows) -Compress"
        )
        inspected = subprocess.run(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
            text=True,
            capture_output=True,
            timeout=8,
            check=False,
            creationflags=0x08000000,
        )
        assert inspected.returncode == 0, inspected.stderr
        decoded: object = json.loads(inspected.stdout)
        assert isinstance(decoded, list)
        rows = [object_map(row) for row in decoded]
        by_pid: dict[int, dict[str, object]] = {}
        for row in rows:
            pid, parent, birth = row["pid"], row["parent"], row["birth"]
            assert isinstance(pid, int) and isinstance(parent, int)
            assert isinstance(birth, str) and birth
            by_pid[pid] = row
        assert set(by_pid) == set(targets)
        for pid in targets:
            visited: set[int] = set()
            while pid != child.pid:
                assert pid not in visited and pid in by_pid
                visited.add(pid)
                parent = by_pid[pid]["parent"]
                assert isinstance(parent, int)
                pid = parent
        assert child.poll() is None and self.members() == audience
        self._call("GenerateConsoleCtrlEvent", 0 if event == "INT" else 1, 0)
        return {
            "api": "GenerateConsoleCtrlEvent",
            "event": "CTRL_C_EVENT" if event == "INT" else "CTRL_BREAK_EVENT",
            "process_group_argument": 0,
            "console_root_owned_pid": child.pid,
            "admitted_console_clients": audience,
            "client_identity_rows": rows,
            "all_other_clients_are_owned_descendants": True,
            "probe_ignores_ctrl_c": True,
            "signal_sent": True,
        }

    def detach(self) -> None:
        """Detach only the owning probe after its child has joined or failed admission."""
        self._call("FreeConsole")
