from __future__ import annotations

import dataclasses
from datetime import datetime, timezone
import importlib.util
from pathlib import Path
import sys
import types
import typing


class FakeUserError(Exception):
    pass


class FakeReturn:
    def __init__(self, calldata: typing.Any) -> None:
        self.calldata = calldata


class FakeAddress:
    def __init__(self, hex_str: str) -> None:
        clean = hex_str.strip()
        if not clean.startswith("0x"):
            clean = "0x" + clean
        self._hex = clean.lower()

    @property
    def as_hex(self) -> str:
        return self._hex

    def __eq__(self, other: object) -> bool:
        if isinstance(other, FakeAddress):
            return self._hex == other._hex
        return False

    def __hash__(self) -> int:
        return hash(self._hex)

    def __repr__(self) -> str:
        return f"Address({self._hex})"


class FakeTreeMap(dict):
    def __class_getitem__(cls, _item: typing.Any) -> type:
        return cls


class FakeWebResponse:
    def __init__(self, status: int, body: bytes | str) -> None:
        self.status = status
        self.body = body


class FakeHarness:
    def __init__(self) -> None:
        self.sender = FakeAddress("0x" + "11" * 20)
        self.value = 0
        self.timestamp = 1_750_000_000
        self.web_responses: dict[str, FakeWebResponse | Exception] = {}
        self.llm_handler: typing.Callable[[str], typing.Any] | None = None
        self.transfers: list[tuple[str, int]] = []

    def set_sender(self, addr: str, value: int = 0) -> None:
        self.sender = FakeAddress(addr)
        self.value = int(value)

    def advance(self, seconds: int) -> None:
        self.timestamp += int(seconds)


def load_contract_module(contract_path: Path) -> tuple[typing.Any, FakeHarness]:
    harness = FakeHarness()

    gl_mod = types.ModuleType("genlayer")
    gl_types = types.ModuleType("genlayer.types")
    gl_storage = types.ModuleType("genlayer.storage")

    gl_types.Address = FakeAddress
    gl_types.u64 = int
    gl_types.u256 = int

    gl_storage.TreeMap = FakeTreeMap
    gl_storage.allow = lambda cls: cls

    class FakeContract:
        def __init_subclass__(cls, **kwargs: typing.Any) -> None:
            super().__init_subclass__(**kwargs)

    class FakeMessage:
        @property
        def sender_address(self) -> FakeAddress:
            return harness.sender

        @property
        def value(self) -> int:
            return harness.value

        @property
        def timestamp(self) -> int:
            return harness.timestamp

        @property
        def raw(self) -> dict[str, typing.Any]:
            dt = datetime.fromtimestamp(harness.timestamp, tz=timezone.utc).isoformat()
            return {"datetime": dt}

    class FakeAccount:
        def __init__(self, addr: FakeAddress) -> None:
            self.addr = addr

        def emit_transfer(self, amount: int) -> None:
            harness.transfers.append((self.addr.as_hex, int(amount)))

    class FakeWeb:
        @staticmethod
        def get(url: str) -> FakeWebResponse:
            if url not in harness.web_responses:
                return FakeWebResponse(404, b"Not Found")
            resp = harness.web_responses[url]
            if isinstance(resp, Exception):
                raise resp
            return resp

    class FakeNondet:
        web = FakeWeb

        @staticmethod
        def exec_prompt(prompt: str, response_format: str = "text") -> typing.Any:
            assert harness.llm_handler is not None, "llm_handler must be configured"
            return harness.llm_handler(prompt)

    class FakeVM:
        UserError = FakeUserError
        Return = FakeReturn
        Result = object

        @staticmethod
        def run_nondet(leader_fn: typing.Callable[[], typing.Any], validator_fn: typing.Callable[[typing.Any], bool]) -> typing.Any:
            res = leader_fn()
            ok = validator_fn(FakeReturn(res))
            if not ok:
                raise FakeUserError("Validator disagreed with leader result")
            return res

    class FakeWrite:
        def __call__(self, fn: typing.Any) -> typing.Any:
            return fn

        @staticmethod
        def payable(fn: typing.Any) -> typing.Any:
            return fn

    class FakePublic:
        write = FakeWrite()
        view = staticmethod(lambda fn: fn)

    gl_mod.contract = types.SimpleNamespace(Contract=FakeContract)
    gl_mod.message = FakeMessage()
    gl_mod.chain = types.SimpleNamespace(Account=FakeAccount)
    gl_mod.nondet = FakeNondet()
    gl_mod.vm = FakeVM()
    gl_mod.public = FakePublic()

    sys.modules["genlayer"] = gl_mod
    sys.modules["genlayer.types"] = gl_types
    sys.modules["genlayer.storage"] = gl_storage

    spec = importlib.util.spec_from_file_location("triage_contract", str(contract_path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["triage_contract"] = mod
    spec.loader.exec_module(mod)
    return mod, harness


def instantiate_triage(mod: typing.Any) -> typing.Any:
    inst = mod.Triage()
    inst.services = FakeTreeMap()
    inst.incidents = FakeTreeMap()
    inst.active_services_by_operator = FakeTreeMap()
    inst.withdrawable_wei = FakeTreeMap()
    return inst
